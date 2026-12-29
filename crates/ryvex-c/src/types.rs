//! The types of C, and the layout of structures and unions: LP64, as the
//! System V ABIs of the Linux targets and those of macOS lay them out,
//! LLP64 with the layout of the Microsoft compiler for Windows
//! ([`Types::ms_layout`]), or ILP32 for the 32-bit Linux targets (i686 and
//! RISC-V 32: [`Types::ilp32`]), where i686 aligns `long long` and
//! `double` to 4 bytes ([`Types::align_cap`]). The big-endian targets
//! (s390x, mips64, ppc64, sparc64) differ by the bits of a bit-field in its
//! unit only ([`Types::big_endian`]). `__int128` has 16 bytes, aligned to
//! 16 but on s390x (to 8), on the targets of 64 bits; those of 32 bits
//! have none.
//!
//! `long double` is `double` (8 bytes) but where [`Types::quad`] says it is
//! the binary128 of IEEE 754: 16 bytes, aligned to 16,
//! which the IR holds in two `i64` values as an `__int128` (see
//! [`crate::quad`] for its constants); or, with [`Types::x87`], the 80-bit
//! extended type of x87 (x86-64 and i686 Linux), in the same two values:
//! 16 bytes aligned to 16 on x86-64, 12 aligned to 4 on i686, its 10 bytes
//! first.
//!
//! A vector of GCC and clang (`__attribute__((vector_size(n)))`,
//! [`Type::Vector`]) is its elements in a row, an integer or floating
//! type, their number a power of two; aligned to its size, or less where
//! clang caps the alignment of vectors on the target
//! ([`Types::vector_align_cap`]): 16 bytes on AArch64 and on x86-64 macOS,
//! 8 on ARMv7. The IR has no vector type: the front-end computes on the
//! elements one by one, and a vector is handled by address, as a
//! structure is.
//!
//! `volatile` and `const` are kept on what a pointer points to
//! ([`Type::Volatile`], [`Type::Const`]); the parser keeps them for the
//! variables and the members, and gives them to the lvalues. `volatile`
//! changes the code; `const` changes neither the layout nor the code (but
//! for the objects with static storage, which go to read-only data): it
//! only tells which type is compatible with another, for `_Generic`.
//! `restrict` is no part of a type. The three are
//! kept apart for a debugger, on each variable and member, by the level of
//! pointer they apply to ([`Qualifiers`]). Enumerations are their
//! underlying integer type, with their number ([`Type::Int`]), which tells
//! them from each other for `_Generic` too. The alignment a name of a type (`typedef`) of
//! a scalar, a structure, a union or an array may give below that of its
//! type is kept on what a pointer points to ([`Type::Aligned`]); the
//! objects and the members declared with such a name are aligned as it
//! says, below or above the alignment of the type ([`Types::named_align`]).
//!
//! `_Atomic`, as a qualifier or as `_Atomic(T)`, is part of a type
//! ([`Type::Atomic`]): of an object, of a member, of the elements of an
//! array, of what a pointer points to. Its values are those of the type
//! inside.

use ryvex_codegen::Arch;
use std::collections::HashSet;
use std::rc::Rc;

/// The integer types, by rank.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IntKind {
    Bool,
    Char,
    Short,
    Int,
    /// `long` where it has 32 bits: Windows, i686, RISC-V 32. A type of its
    /// own, ranked above `int`; [`IntKind::Long`] always has 64 bits.
    Long32,
    Long,
    LongLong,
    /// `__int128`, of 16 bytes aligned on 16, on the 64-bit targets: two
    /// `i64` in values of the IR, the low one first in memory but on the
    /// big-endian targets.
    Int128,
    /// `_BitInt(N)` (C23) of `N` bits, 1 to 128 ([`BITINT_MAXWIDTH`]), or
    /// to 64 on the targets of 32 bits: held in the smallest of `char`,
    /// `short`, `int` and `long long` that has them, aligned as it is, as on
    /// every target clang has it; beyond 64 bits in two doublewords, as an
    /// `__int128`, aligned to 8 bytes, or to 16 where clang aligns them so
    /// ([`Types::bitint_align16`]). The values are kept extended from their
    /// `N` bits (by their sign for a signed type) in those of the storage:
    /// each operation, conversion and read of a value of the type extends
    /// its result again. Not promoted to `int`; ranked by its width, below
    /// the standard type of that width.
    BitInt(u8),
}

/// The widest `_BitInt` (`BITINT_MAXWIDTH`) of the targets of 64 bits: two
/// doublewords, which is also the limit of clang but on x86.
pub const BITINT_MAXWIDTH: u32 = 128;
/// The widest of the targets of 32 bits, which have no `__int128`: that of
/// the widest integer of the IR.
pub const BITINT_MAXWIDTH_ILP32: u32 = 64;

impl IntKind {
    /// The bits of the values of the kind: 1 for `_Bool`, the width of a
    /// `_BitInt`, those of its storage for the others (`long` has 32 bits
    /// where [`IntKind::Long32`] is).
    pub fn width(self) -> u32 {
        match self {
            IntKind::Bool => 1,
            IntKind::Char => 8,
            IntKind::Short => 16,
            IntKind::Int | IntKind::Long32 => 32,
            IntKind::Long | IntKind::LongLong => 64,
            IntKind::Int128 => 128,
            IntKind::BitInt(n) => n as u32,
        }
    }

    /// The rank of the usual arithmetic conversions: by width, a standard
    /// type above a `_BitInt` of its width, `long` (of 32 bits) above `int`,
    /// `long long` above a `long` of its width.
    fn rank(self) -> (u32, u8) {
        let order = match self {
            IntKind::BitInt(_) => 0,
            IntKind::Long32 => 2,
            IntKind::Long => 3,
            IntKind::LongLong => 4,
            _ => 1,
        };
        (self.width(), order)
    }
}

/// Two types are equal (`==`) when the code that handles their values is the
/// same: neither [`Type::Const`] nor what tells apart the integer types of
/// the same values ([`Type::Int`]) counts.
/// [`Types::compatible`] compares types as C does, and [`Type::identical`]
/// all that is written in them.
#[derive(Clone, Debug)]
pub enum Type {
    Void,
    /// An integer: its kind, whether it is signed (`_Bool` is not), and what
    /// tells it from the types that have the same values: the number of the
    /// enumeration it is the type of (two enumerations are not compatible
    /// with each other, but each is with its integer type), [`PLAIN_CHAR`]
    /// for `char`, which is neither `signed char` nor `unsigned char`, or 0.
    /// A value computed by an operator has 0 ([`promote`]).
    Int(IntKind, bool, u32),
    /// A float of 16 bits, whose value is its bits in an `i16` of the IR:
    /// `_Float16`, or with `true` `__fp16`, a type of storage, a `float` in
    /// every operation.
    Half(bool),
    Float,
    /// `double`, and `long double` (with `true`): the same representation,
    /// or binary128 where [`Types::quad`] says so.
    Double(bool),
    /// `_Float128`, `__float128` on x86: the binary128 of IEEE 754, a type of
    /// its own where `long double` is that format too.
    Float128,
    Ptr(Rc<Type>),
    /// An array; no length for an array of unknown size.
    Array(Rc<Type>, Option<u64>),
    /// An array whose length is known when the program runs, in a function
    /// only: its elements, and the local (an `unsigned long` of the
    /// function, hidden) that holds its size in bytes once its declaration
    /// is reached. [`Types::size`] gives 0 for it: the parser reads the
    /// local wherever the size is used.
    Vla(Rc<Type>, u32),
    Func(Rc<FuncType>),
    /// A structure or a union, by its index in the table of records; or a
    /// `_Complex` type, whose two parts are the members of a structure as
    /// far as its memory and its calls go ([`Type::complex`]).
    Record(u32),
    /// A vector (`__attribute__((vector_size(n)))`): its element, an
    /// integer or a floating type, the number of its elements (a power of
    /// two), and its alignment in bytes. Its size is that of its elements.
    Vector(Rc<Type>, u32, u32),
    /// A `volatile` type, as what a pointer points to and nowhere else:
    /// `Ptr(Volatile(int))` is `volatile int *`. No object and no
    /// expression has this type: reading through the pointer gives an
    /// lvalue of the type inside, marked volatile.
    Volatile(Rc<Type>),
    /// A `const` type, as what a pointer points to and nowhere else, as
    /// [`Type::Volatile`] is, which it may hold: `Ptr(Const(Volatile(int)))`
    /// is `const volatile int *`. What a pointer to an array points to is a
    /// `const` array when its elements are `const`.
    Const(Rc<Type>),
    /// A type (a scalar, a structure, a union, an array) named by a
    /// `typedef` that gives it an alignment below its own (`typedef int u32a
    /// __attribute__((aligned(1)))`, as GCC and clang lower it), as what a
    /// pointer points to and nowhere else:
    /// `Ptr(Aligned(int, 1))` is `u32a *`, and `Ptr(Volatile(Aligned(int,
    /// 1)))` is `volatile u32a *`. Reading or writing through the pointer
    /// gives an lvalue of the type inside, whose accesses say that
    /// alignment. An object or a member declared with such a name has the
    /// type inside, and the alignment of the name beside it
    /// ([`Member::named_align`], [`Types::named_align`]).
    Aligned(Rc<Type>, u32),
    /// An `_Atomic` type: an integer, a floating type or a pointer of 1, 2,
    /// 4 or 8 bytes, aligned to its size, or a `_Complex` one of any
    /// ([`Types::atomic_align8`]). Lvalues have it, and what a
    /// pointer points to; no value has it: the lvalue conversion gives a
    /// value of the type inside ([`Type::value`]), read by one atomic
    /// operation, and an assignment writes one ([`crate::ast::AtomicOp`]).
    /// Neither the parameters nor the result of a [`FuncType`] have it:
    /// they are values.
    Atomic(Rc<Type>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct FuncType {
    pub ret: Type,
    pub params: Vec<Type>,
    pub variadic: bool,
    /// Declared with a list of parameters (`int f(void)`), not `int f()`.
    pub prototyped: bool,
    /// The convention the function has when it is not that of the target:
    /// `ms_abi` on the Unix systems of x86-64, `sysv_abi` on Windows. The
    /// types of two functions of different conventions are not compatible.
    pub conv: ryvex_ir::Conv,
}

/// The qualifiers `const` and `volatile` of an lvalue, or of what a pointer
/// points to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cv {
    pub constant: bool,
    pub volatile: bool,
}

impl Cv {
    /// No qualifier.
    pub const NONE: Cv = Cv { constant: false, volatile: false };

    /// The qualifiers of both.
    pub fn or(self, o: Cv) -> Cv {
        Cv { constant: self.constant || o.constant, volatile: self.volatile || o.volatile }
    }
}

/// The qualifiers of a declared object and of what it points to, for a
/// debugger: bit `i` of each mask is set when the object reached through
/// `i` pointers has the qualifier (bit 0: the object itself; bit 1: what it
/// points to). An array has the qualifiers of its elements, at the same
/// level; the type of a function has none (those of what it returns are
/// not counted).
///
/// They also keep the name of a type (`typedef`) the declaration used, for
/// a debugger too ([`Qualifiers::name`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Qualifiers {
    pub constant: u32,
    pub volatile: u32,
    pub restrict: u32,
    /// The name of a type the declaration was written with: the type the
    /// name stands for is the innermost part of the type of the object
    /// (what its pointers, arrays and functions end with), at the depth
    /// where the rest has as many levels as that type ([`Type::depth`]).
    pub name: Option<TypeName>,
}

/// The use of the name of a type ([`Types::typedefs`]) in a declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TypeName {
    /// The index of the name in [`Types::typedefs`].
    pub id: u32,
    /// The qualifiers written with it: `const` (1), `volatile` (2),
    /// `restrict` (4); those its type has of itself are not counted.
    pub quals: u8,
}

impl Qualifiers {
    /// Neither qualifiers nor the name of a type.
    pub fn is_empty(self) -> bool {
        self.constant | self.volatile | self.restrict == 0 && self.name.is_none()
    }

    /// Those of what the object points to, as those of an object.
    pub fn below(self) -> Qualifiers {
        Qualifiers {
            constant: self.constant >> 1,
            volatile: self.volatile >> 1,
            restrict: self.restrict >> 1,
            name: self.name,
        }
    }

    /// Those of a pointer without qualifiers to an object that has these.
    pub fn above(self) -> Qualifiers {
        Qualifiers {
            constant: self.constant << 1,
            volatile: self.volatile << 1,
            restrict: self.restrict << 1,
            name: self.name,
        }
    }

    pub fn or(self, o: Qualifiers) -> Qualifiers {
        Qualifiers {
            constant: self.constant | o.constant,
            volatile: self.volatile | o.volatile,
            restrict: self.restrict | o.restrict,
            name: self.name.or(o.name),
        }
    }
}

/// A name of a type (`typedef`), for a debugger.
#[derive(Clone, Debug, PartialEq)]
pub struct Typedef {
    pub name: Rc<str>,
    pub ty: Type,
    /// The qualifiers of the type, and the name it was written with.
    pub quals: Qualifiers,
    /// Where it is declared: the file and the line.
    pub file: u32,
    pub line: u32,
}

/// A bit-field while its structure is laid out, see [`Types::layout`].
struct Run {
    field: usize,
    first: u64,
    from: u64,
    to: u64,
}

/// What an access of a bit-field takes: its storage unit, or fewer bytes
/// where that has some of another member, which another thread may write
/// (C11 3.14), or runs past the end of the structure.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BitUnit {
    /// Where it is, from the start of what the field is a member of.
    pub offset: u64,
    /// Its bytes, 1 to 9.
    pub bytes: u32,
    /// The lowest bit of the bit-field in it, read as an integer of the
    /// target, and its width.
    pub low: u32,
    pub width: u32,
}

/// A member of a structure or a union.
#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    /// No name: an anonymous structure or union, or an unnamed bit-field.
    pub name: Option<Rc<str>>,
    pub ty: Type,
    /// The byte offset; for a bit-field, that of its storage unit (an object
    /// of its type, aligned).
    pub offset: u64,
    /// For a bit-field: the offset of its lowest bit in the unit read as an
    /// integer of the target, and its width.
    pub bits: Option<(u32, u32)>,
    /// For a bit-field: the bytes that its accesses take.
    pub unit: Option<BitUnit>,
    /// Declared `volatile`: every access of the member is performed.
    pub volatile: bool,
    /// Its qualifiers, for a debugger.
    pub quals: Qualifiers,
    /// The alignment the name of its type gives it ([`Member::named_align`]).
    pub named_align: NamedAlign,
}

impl Field {
    /// Where its accesses start.
    pub fn place(&self) -> u64 {
        self.unit.map_or(self.offset, |u| u.offset)
    }

    /// The unit of a bit-field alone in it.
    fn whole_unit(&mut self, bytes: u64) {
        self.unit = self.bits.map(|(low, width)| BitUnit { offset: self.offset, bytes: bytes as u32, low, width });
    }

    /// The real or the imaginary part of a `_Complex` object.
    fn of_part(ty: Type, offset: u64) -> Field {
        Field {
            name: None,
            ty,
            offset,
            unit: None,
            bits: None,
            volatile: false,
            quals: Qualifiers::default(),
            named_align: NamedAlign::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    pub tag: Option<Rc<str>>,
    pub union: bool,
    pub fields: Vec<Field>,
    pub size: u64,
    pub align: u64,
    /// The alignment its members give it, what each asks included, but not
    /// what the structure itself asks (`__attribute__((aligned))` on it):
    /// clang's unadjusted alignment, by which AAPCS64 places a composite
    /// of 16 bytes in an even pair of registers ([`crate::abi::even_pair`]).
    pub natural_align: u64,
    pub complete: bool,
}

/// A member to lay out.
#[derive(Clone, Debug, PartialEq)]
pub struct Member {
    /// None for an anonymous structure or union, or an unnamed bit-field.
    pub name: Option<Rc<str>>,
    pub ty: Type,
    /// The width of a bit-field.
    pub width: Option<u32>,
    /// The alignment asked with an attribute or `_Alignas`; 1 for none.
    pub align: u64,
    /// `__attribute__((packed))` on the member: it is aligned as asked, or
    /// not at all.
    pub packed: bool,
    pub volatile: bool,
    /// Its qualifiers, for a debugger ([`Field::quals`]).
    pub quals: Qualifiers,
    /// The alignment the name of a type it was declared with gives it in
    /// place of that of its type, below or above it (`typedef unsigned u32a
    /// __attribute__((aligned(1)))`: 1, for a `u32a` and an array of them):
    /// see [`Types::named_align`].
    pub named_align: NamedAlign,
}

impl Member {
    pub fn new(name: Option<Rc<str>>, ty: Type) -> Member {
        Member {
            name,
            ty,
            width: None,
            align: 1,
            packed: false,
            volatile: false,
            quals: Qualifiers::default(),
            named_align: NamedAlign::NONE,
        }
    }
}

/// The alignment the name of a type (`typedef`) with an attribute `aligned`
/// gives what is declared with it in place of that of its type, below or
/// above it, 0 for none: that of the object, and of the elements of an
/// array of them (`typedef int u32a __attribute__((aligned(1)))`, `u32a
/// a[4]`), but not that of the elements of an array the name itself stands
/// for (`typedef int quad[4] __attribute__((aligned(16)))`): an element of
/// a `quad` is an `int`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NamedAlign {
    pub align: u64,
    /// How many times an array the type so aligned is.
    pub dims: u32,
}

impl NamedAlign {
    pub const NONE: NamedAlign = NamedAlign { align: 0, dims: 0 };

    /// The alignment `align` (0 for none) of the type `t` itself.
    pub fn of(t: &Type, align: u64) -> NamedAlign {
        if align == 0 { NamedAlign::NONE } else { NamedAlign { align, dims: t.dims() } }
    }

    /// The alignment of an object of type `t`, the one declared or an
    /// element of it, as it has it; 0 for none.
    pub fn on(self, t: &Type) -> u64 {
        if t.dims() >= self.dims { self.align } else { 0 }
    }

    pub fn is_none(self) -> bool {
        self.align == 0
    }
}

/// What a structure or a union says of its layout, besides its members.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Packing {
    /// `__attribute__((packed))`: no member is aligned unless it asks.
    pub packed: bool,
    /// The alignment asked with an attribute; 0 or 1 for none.
    pub align: u64,
    /// `#pragma pack(n)`: no member is aligned to more than `n` bytes; 0
    /// for none.
    pub pack: u64,
}

/// What tells `char` from the type with the same values, `signed char` or
/// `unsigned char` ([`Type::Int`]).
pub const PLAIN_CHAR: u32 = u32::MAX;

pub const INT: Type = Type::int(IntKind::Int, true);
pub const UINT: Type = Type::int(IntKind::Int, false);
pub const LONG: Type = Type::int(IntKind::Long, true);
pub const ULONG: Type = Type::int(IntKind::Long, false);
pub const BOOL: Type = Type::int(IntKind::Bool, false);
pub const DOUBLE: Type = Type::Double(false);
pub const HALF: Type = Type::Half(false);

/// The types of the parts of the `_Complex` types: the floating types, as C
/// has them, and the integers, as GNU C does.
const COMPLEX_PARTS: &[Type] = &[
    Type::Float,
    Type::Double(false),
    Type::Double(true),
    Type::Float128,
    Type::Int(IntKind::Char, true, PLAIN_CHAR),
    Type::Int(IntKind::Char, false, PLAIN_CHAR),
    Type::int(IntKind::Char, true),
    Type::int(IntKind::Char, false),
    Type::int(IntKind::Short, true),
    Type::int(IntKind::Short, false),
    INT,
    UINT,
    Type::int(IntKind::Long32, true),
    Type::int(IntKind::Long32, false),
    LONG,
    ULONG,
    Type::int(IntKind::LongLong, true),
    Type::int(IntKind::LongLong, false),
];
/// The number a [`Type::Record`] has for the first of the `_Complex` types,
/// the others after it: above those of any structure of a unit.
const FIRST_COMPLEX: u32 = 0xffff_ff00;

impl PartialEq for Type {
    fn eq(&self, o: &Type) -> bool {
        self.equal(o, false)
    }
}

impl Type {
    /// An integer type that is not that of an enumeration.
    pub const fn int(kind: IntKind, signed: bool) -> Type {
        Type::Int(kind, signed, 0)
    }

    pub fn ptr(to: Type) -> Type {
        Type::Ptr(Rc::new(to))
    }

    /// A pointer to `to`, with the qualifiers `cv`. A function has none:
    /// those written before a declarator like `const int (*f)(void)` are
    /// those of what it returns, a value, which has none either (C17
    /// 6.7.6.3p5), as with GCC.
    pub fn ptr_to(to: Type, cv: Cv) -> Type {
        let cv = if to.is_func() { Cv::NONE } else { cv };
        let to = if cv.volatile { Type::Volatile(Rc::new(to)) } else { to };
        Type::ptr(if cv.constant { Type::Const(Rc::new(to)) } else { to })
    }

    /// A pointer to `to`, with the qualifiers `cv`, aligned to `align` bytes
    /// when that is not 0 ([`Type::Aligned`]).
    pub fn ptr_to_aligned(to: Type, cv: Cv, align: u32) -> Type {
        let to = if align == 0 { to } else { Type::Aligned(Rc::new(to), align) };
        Type::ptr_to(to, cv)
    }

    /// Whether two types are equal: all that is in them with `exact`, else
    /// without [`Type::Const`] and the last part of [`Type::Int`].
    fn equal(&self, o: &Type, exact: bool) -> bool {
        match (self, o) {
            (Type::Const(a), Type::Const(b)) => a.equal(b, exact),
            (Type::Const(a), b) if !exact => a.equal(b, exact),
            (a, Type::Const(b)) if !exact => a.equal(b, exact),
            (Type::Int(a, s, e), Type::Int(b, t, f)) => a == b && s == t && (!exact || e == f),
            (Type::Double(a), Type::Double(b)) | (Type::Half(a), Type::Half(b)) => a == b,
            (Type::Ptr(a), Type::Ptr(b))
            | (Type::Volatile(a), Type::Volatile(b))
            | (Type::Atomic(a), Type::Atomic(b)) => a.equal(b, exact),
            (Type::Array(a, n), Type::Array(b, m)) => n == m && a.equal(b, exact),
            (Type::Vla(a, n), Type::Vla(b, m)) => n == m && a.equal(b, exact),
            (Type::Aligned(a, n), Type::Aligned(b, m)) => n == m && a.equal(b, exact),
            (Type::Vector(a, n, l), Type::Vector(b, m, k)) => (n, l) == (m, k) && a.equal(b, exact),
            (Type::Record(a), Type::Record(b)) => a == b,
            (Type::Func(f), Type::Func(g)) => {
                f.ret.equal(&g.ret, exact)
                    && (f.variadic, f.prototyped, f.params.len()) == (g.variadic, g.prototyped, g.params.len())
                    && f.conv == g.conv
                    && f.params.iter().zip(&g.params).all(|(a, b)| a.equal(b, exact))
            }
            (Type::Void, Type::Void) | (Type::Float, Type::Float) | (Type::Float128, Type::Float128) => true,
            _ => false,
        }
    }

    /// Whether two types are the same in all that is written in them, their
    /// `const` and their enumerations too.
    pub fn identical(&self, o: &Type) -> bool {
        self.equal(o, true)
    }

    /// The marks [`Type::Const`] and [`Type::Volatile`] around a type that a
    /// pointer points to.
    pub fn cv(&self) -> Cv {
        match self {
            Type::Const(t) => Cv { constant: true, ..t.cv() },
            Type::Volatile(_) => Cv { volatile: true, ..Cv::NONE },
            _ => Cv::NONE,
        }
    }

    /// The qualifiers of what a pointer points to.
    pub fn pointee_cv(&self) -> Cv {
        match self {
            Type::Ptr(t) => t.cv(),
            _ => Cv::NONE,
        }
    }

    /// The levels of pointers, arrays and functions (what they return) the
    /// type is made of, around a type that has none: the depth of the name
    /// of a type in a declaration ([`Qualifiers::name`]).
    pub fn depth(&self) -> u32 {
        match self {
            Type::Ptr(t) | Type::Array(t, _) | Type::Vla(t, _) => 1 + t.depth(),
            Type::Func(f) => 1 + f.ret.depth(),
            Type::Const(t) | Type::Volatile(t) | Type::Aligned(t, _) | Type::Atomic(t) => t.depth(),
            _ => 0,
        }
    }

    /// How many times the type is an array: 2 for `int[4][3]`.
    pub fn dims(&self) -> u32 {
        match self {
            Type::Array(t, _) | Type::Vla(t, _) => 1 + t.dims(),
            _ => 0,
        }
    }

    /// The type without the marks of [`Type::Const`], [`Type::Volatile`]
    /// and [`Type::Aligned`].
    pub fn unqualified(&self) -> &Type {
        match self {
            Type::Const(t) | Type::Volatile(t) => t.unqualified(),
            Type::Aligned(t, _) => t,
            t => t,
        }
    }

    pub fn is_atomic(&self) -> bool {
        matches!(self, Type::Atomic(_))
    }

    /// The type of the values of an object of this type: the type inside
    /// an `_Atomic` one, else itself.
    pub fn value(&self) -> &Type {
        match self {
            Type::Atomic(t) => t,
            t => t,
        }
    }

    /// The alignment a pointer says of what it points to, when a name of a
    /// type gave it one below that of the type ([`Type::Aligned`]).
    pub fn pointee_align(&self) -> Option<u32> {
        let Type::Ptr(t) = self else { return None };
        let mut t = t;
        while let Type::Const(inner) | Type::Volatile(inner) = &**t {
            t = inner;
        }
        match **t {
            Type::Aligned(_, a) => Some(a),
            _ => None,
        }
    }

    /// `char`, signed or not on the target.
    pub fn plain_char(signed: bool) -> Type {
        Type::Int(IntKind::Char, signed, PLAIN_CHAR)
    }

    /// `signed char` or `unsigned char`.
    pub fn char_type(signed: bool) -> Type {
        Type::int(IntKind::Char, signed)
    }

    pub fn is_void(&self) -> bool {
        matches!(self, Type::Void)
    }

    pub fn is_integer(&self) -> bool {
        matches!(self, Type::Int(..))
    }

    pub fn is_float(&self) -> bool {
        matches!(self, Type::Half(_) | Type::Float | Type::Double(_) | Type::Float128)
    }

    /// A float of 16 bits, `_Float16` or `__fp16`.
    pub fn is_half(&self) -> bool {
        matches!(self, Type::Half(_))
    }

    pub fn is_arith(&self) -> bool {
        self.is_integer() || self.is_float()
    }

    pub fn is_pointer(&self) -> bool {
        matches!(self, Type::Ptr(_))
    }

    pub fn is_scalar(&self) -> bool {
        self.is_arith() || self.is_pointer()
    }

    /// An array, of a length known when the program is compiled or not.
    pub fn is_array(&self) -> bool {
        matches!(self, Type::Array(..) | Type::Vla(..))
    }

    /// Whether the size of the type is known only when the program runs:
    /// an array of variable length, or an array of such arrays.
    pub fn is_vla(&self) -> bool {
        matches!(self, Type::Vla(..))
    }

    /// Whether the type names an array of variable length, itself or
    /// through pointers and arrays (C17 6.7.6: variably modified).
    pub fn is_variably_modified(&self) -> bool {
        match self {
            Type::Vla(..) => true,
            Type::Ptr(t) | Type::Array(t, _) | Type::Const(t) | Type::Volatile(t) | Type::Aligned(t, _) => {
                t.is_variably_modified()
            }
            _ => false,
        }
    }

    pub fn is_func(&self) -> bool {
        matches!(self, Type::Func(_))
    }

    /// A structure or a union, or a `_Complex` type, which is one of two
    /// members for what only moves its value.
    pub fn is_record(&self) -> bool {
        matches!(self, Type::Record(_))
    }

    /// The `_Complex` type whose parts have this type; `None` where C and
    /// GNU C have none (`_Bool`, an enumeration, `__int128`, `_BitInt`).
    pub fn complex(part: &Type) -> Option<Type> {
        let at = COMPLEX_PARTS.iter().position(|t| t.identical(part))?;
        Some(Type::Record(FIRST_COMPLEX + at as u32))
    }

    /// The type of the parts of a `_Complex` type, `None` for another type.
    pub fn complex_part(&self) -> Option<&'static Type> {
        match self {
            Type::Record(id) => COMPLEX_PARTS.get(id.checked_sub(FIRST_COMPLEX)? as usize),
            _ => None,
        }
    }

    pub fn is_complex(&self) -> bool {
        self.complex_part().is_some()
    }

    /// An arithmetic type, a `_Complex` one too.
    pub fn is_number(&self) -> bool {
        self.is_arith() || self.is_complex()
    }

    /// A scalar as C means it (6.2.5p21), a `_Complex` type too.
    pub fn is_scalar_or_complex(&self) -> bool {
        self.is_scalar() || self.is_complex()
    }

    pub fn is_vector(&self) -> bool {
        matches!(self, Type::Vector(..))
    }

    /// A structure, a union or a vector: a value handled by address.
    pub fn is_aggregate_value(&self) -> bool {
        matches!(self, Type::Record(_) | Type::Vector(..))
    }

    /// The element of a vector and their number.
    pub fn vector(&self) -> Option<(&Type, u32)> {
        match self {
            Type::Vector(e, n, _) => Some((e, *n)),
            _ => None,
        }
    }

    pub fn is_bool(&self) -> bool {
        matches!(self, Type::Int(IntKind::Bool, _, _))
    }

    pub fn is_signed(&self) -> bool {
        matches!(self, Type::Int(_, true, _))
    }

    /// Whether this is `__int128` or `unsigned __int128`.
    pub fn is_int128(&self) -> bool {
        matches!(self, Type::Int(IntKind::Int128, _, _))
    }

    /// Whether this is a `_BitInt` of more than 64 bits.
    pub fn is_wide_bitint(&self) -> bool {
        matches!(self, Type::Int(IntKind::BitInt(n), _, _) if *n > 64)
    }

    /// Whether this is an integer of more than 64 bits, whose values are
    /// two `i64` of the IR: `__int128`, or a `_BitInt` as wide.
    pub fn is_wide_int(&self) -> bool {
        self.is_int128() || self.is_wide_bitint()
    }

    /// What a pointer or an array points to, without its qualifiers.
    pub fn pointee(&self) -> Option<&Type> {
        match self {
            Type::Ptr(t) | Type::Array(t, _) | Type::Vla(t, _) => Some(t.unqualified()),
            _ => None,
        }
    }

    /// Whether this is a pointer to a volatile type.
    pub fn points_to_volatile(&self) -> bool {
        self.pointee_cv().volatile
    }

    pub fn func(&self) -> Option<&Rc<FuncType>> {
        match self {
            Type::Func(f) => Some(f),
            Type::Ptr(t) => match t.unqualified() {
                Type::Func(f) => Some(f),
                _ => None,
            },
            _ => None,
        }
    }

    /// Whether the name of a type (`typedef`) of this type may align it
    /// below or above its alignment ([`Types::named_align`]): a scalar, a
    /// structure, a union or an array (a vector has its alignment in its
    /// type).
    pub fn takes_named_align(&self) -> bool {
        self.value().is_scalar() || self.is_record() || self.is_array()
    }

    /// The type a value of this type has once used: arrays become pointers
    /// to their first element, functions pointers to them.
    pub fn decay(&self) -> Type {
        match self {
            Type::Array(t, _) | Type::Vla(t, _) => Type::Ptr(t.clone()),
            Type::Func(_) => Type::ptr(self.clone()),
            t => t.clone(),
        }
    }

    pub fn int_kind(&self) -> Option<IntKind> {
        match self {
            Type::Int(k, _, _) => Some(*k),
            _ => None,
        }
    }
}

/// The table of structures and unions, with the sizes of all types.
#[derive(Clone, Debug, Default)]
pub struct Types {
    pub records: Vec<Record>,
    /// The unions with the attribute `transparent_union`, by index: an
    /// argument of the type of any of their members is one of a parameter
    /// of such a type, passed as the first member is.
    pub transparent: HashSet<u32>,
    /// The `_Complex` types as structures of two members, their parts, in
    /// the order of [`Type::complex`] ([`Types::with_complex`]).
    pub complex: Vec<Record>,
    /// Structures are laid out as the Microsoft compiler does (Windows):
    /// see [`Types::layout`].
    pub ms_layout: bool,
    /// The target is big-endian: bit-fields take their unit from its most
    /// significant bit.
    pub big_endian: bool,
    /// Pointers have 4 bytes (ILP32: i686, RISC-V 32), not 8.
    pub ilp32: bool,
    /// The alignment of a scalar is at most this many bytes, 0 for no
    /// limit: 4 on i686, where `long long` and `double` are aligned to 4
    /// bytes in structures, as the System V i386 ABI has them; 8 on s390x,
    /// where `__int128` is.
    pub align_cap: u64,
    /// The largest alignment of a vector, 0 for none: clang aligns a
    /// vector to its size, but to at most 16 bytes on AArch64 and on
    /// x86-64 macOS, 8 on ARMv7.
    pub vector_align_cap: u64,
    /// A `_BitInt` of more than 64 bits is aligned to 16 bytes, as clang has
    /// it on AArch64 and LoongArch64; to 8 elsewhere.
    pub bitint_align16: bool,
    /// An `_Atomic` number of 16 bytes is aligned as one that is not, and
    /// only those of 8 bytes or less to their size, as clang has it on
    /// LoongArch64, MIPS64, SPARC64, ARMv7 and i686; to 16 bytes elsewhere.
    pub atomic_align8: bool,
    /// The least alignment of an array of 16 bytes or more with static
    /// storage, 0 for none: 16 on x86-64 but on Windows, as its System V
    /// ABI has it, which clang and GCC follow (code that reaches the array
    /// of another unit may count on it).
    pub large_array_align: u64,
    /// `long double` is not `double` but a type of 128 bits or of 80 that
    /// the IR holds in two `i64` values: the binary128 of IEEE 754, of 16
    /// bytes (see [`crate::abi::Conv::quad_long_double`]), or the extended
    /// type of x87 with [`Types::x87`].
    pub quad: bool,
    /// With [`Types::quad`]: `long double` is the 80-bit extended type of
    /// x87 (x86-64 and i686 Linux: [`crate::abi::x87_long_double`]), whose
    /// 10 bytes are the low doubleword of its pair and the 16 low bits of
    /// the high one; the bits above are padding, which nothing reads. 16
    /// bytes aligned to 16, or 12 aligned to 4 on i686.
    pub x87: bool,
    /// The target has `_Float128` ([`crate::abi::has_float128`]).
    pub float128: bool,
    /// The target has `_Float16` ([`has_half`]).
    pub half: bool,
    /// The target has `__fp16`, a type of storage: ARM.
    pub fp16: bool,
    /// The operations on `_Float16` within an expression are done in
    /// `float`, and what is assigned, cast, passed or compared alone is
    /// rounded to 16 bits, as clang has it on every target but AArch64, where
    /// each operation is rounded.
    pub half_excess: bool,
    /// macOS on Apple Silicon: a `_Float16` among variable arguments is a
    /// `double`, which `va_arg` rounds again; it is passed as it is
    /// elsewhere.
    pub half_varargs_double: bool,
    /// x86-64 System V on macOS and FreeBSD: a vector of one `long long`
    /// crosses calls as that integer, alone or in an aggregate, where Linux
    /// and Android have it in a register of SSE (as clang has them).
    pub mmx_integer: bool,
    /// x86-64 System V where the compiler of the platform is clang (macOS,
    /// FreeBSD, Android): a bit-field without a name gives its eightbyte no
    /// class, as other padding. GCC, whose convention Linux has, makes it
    /// an INTEGER.
    pub unnamed_bits_pad: bool,
    /// A bit-field without a name, even of width 0, aligns the structure as
    /// its type, as one with a name does (the convention of Arm).
    pub unnamed_bits_align: bool,
    /// Why a `long double` does not cross a call to another module as the
    /// C convention has it, on the targets where RYVEX has the 64-bit
    /// `double` for it and C another type: see
    /// [`crate::abi::long_double_refused`].
    pub long_double_refused: Option<&'static str>,
    /// The floats cross calls as soft float has them, in the core registers
    /// and on the stack, with no homogeneous aggregate: the AAPCS of Android
    /// on ARMv7 (`armeabi-v7a`, [`ryvex_codegen::Target::softfp`]), where
    /// every function follows the base standard that the functions with
    /// variable arguments follow on ARMv7 Linux.
    pub soft_float: bool,
    /// The names of types the unit declares (`typedef`), for a debugger.
    pub typedefs: Vec<Typedef>,
    /// In C23, the structure that is never complete `nullptr_t` points to
    /// (see [`Types::is_nullptr`]).
    pub nullptr_record: Option<u32>,
    /// In the Microsoft layout, the alignment a structure or a union
    /// requires of the places it is a member of, by record, where it has
    /// one: what its attribute `aligned` asks, and what its members require
    /// (an attribute `aligned` of theirs, the name of a type aligned above
    /// its type, or a record that requires one), which neither `#pragma
    /// pack` nor `packed` lowers, as clang has it.
    pub required_aligns: std::collections::HashMap<u32, u64>,
    /// The symbols declared weak (`__attribute__((weak))`, `#pragma weak`,
    /// `weakref`): one the unit defines may be replaced by the definition of
    /// another module, one it does not may be absent, its address null.
    /// [`crate::consteval`] does not take their addresses as true.
    pub weak: std::collections::HashSet<std::rc::Rc<str>>,
}

/// Whether an architecture has `_Float16`: clang refuses it on the others, but
/// s390x, which holds one at the top of a register of floats and which RYVEX
/// leaves out.
pub fn has_half(arch: Arch) -> bool {
    use Arch::*;
    matches!(arch, X86_64 | I686 | Aarch64 | Armv7 | Riscv64 | Riscv32 | Loongarch64)
}

impl Types {
    pub fn record(&self, id: u32) -> &Record {
        match id.checked_sub(FIRST_COMPLEX) {
            Some(k) => &self.complex[k as usize],
            None => &self.records[id as usize],
        }
    }

    /// The table with the `_Complex` types, laid out for the target the
    /// other fields describe.
    pub fn with_complex(mut self) -> Types {
        self.complex = COMPLEX_PARTS
            .iter()
            .map(|part| {
                let (size, align) = (self.size(part), self.align(part));
                Record {
                    tag: None,
                    union: false,
                    fields: [0, size].map(|offset| Field::of_part(part.clone(), offset)).to_vec(),
                    size: 2 * size,
                    align,
                    natural_align: align,
                    complete: true,
                }
            })
            .collect();
        self
    }

    /// The member of a `_Complex` type that is its real part, or its
    /// imaginary one.
    pub fn part_field(&self, complex: &Type, imaginary: bool) -> Field {
        let Type::Record(id) = complex else { unreachable!("a _Complex type") };
        self.record(*id).fields[usize::from(imaginary)].clone()
    }

    /// Whether a type is a `long double` of 128 bits, or of 80 with
    /// [`Types::x87`], or `_Float128`: two `i64` in the IR.
    pub fn is_quad(&self, t: &Type) -> bool {
        match t.unqualified() {
            Type::Double(true) => self.quad,
            Type::Float128 => true,
            _ => false,
        }
    }

    /// Whether a type is a `long double` of x87.
    pub fn is_x87(&self, t: &Type) -> bool {
        self.x87 && *t.unqualified() == Type::Double(true)
    }

    /// The format of the values of a type of [`Types::is_quad`]: binary128,
    /// or the extended format of x87.
    pub fn quad_format(&self, t: &Type) -> crate::quad::Format {
        if self.is_x87(t) { crate::quad::X87 } else { crate::quad::QUAD }
    }

    /// Whether the values of a type are two `i64` in the IR: `__int128`, a
    /// `_BitInt` of more than 64 bits, a `long double` of 128 bits and
    /// `_Float128`.
    pub fn is_pair(&self, t: &Type) -> bool {
        t.is_wide_int() || self.is_quad(t)
    }

    /// The widest `_BitInt` of the target.
    pub fn bitint_maxwidth(&self) -> u32 {
        if self.ilp32 { BITINT_MAXWIDTH_ILP32 } else { BITINT_MAXWIDTH }
    }

    /// The bytes of a pointer: 8, or 4 on an ILP32 target.
    pub fn pointer_size(&self) -> u64 {
        if self.ilp32 { 4 } else { 8 }
    }

    /// The size in bytes; 0 for void, functions and incomplete types (and
    /// 1 for void under `sizeof`, as GNU C has it, decided by the caller).
    pub fn size(&self, t: &Type) -> u64 {
        match t {
            Type::Void | Type::Func(_) => 0,
            Type::Int(k, _, _) => match k {
                IntKind::Bool | IntKind::Char => 1,
                IntKind::Short => 2,
                IntKind::Int | IntKind::Long32 => 4,
                IntKind::Long | IntKind::LongLong => 8,
                IntKind::Int128 => 16,
                IntKind::BitInt(n) => (*n as u64).div_ceil(8).next_power_of_two(),
            },
            Type::Half(_) => 2,
            Type::Float => 4,
            Type::Double(true) if self.x87 && self.ilp32 => 12,
            Type::Double(true) if self.quad => 16,
            Type::Float128 => 16,
            Type::Double(_) => 8,
            Type::Ptr(_) => self.pointer_size(),
            Type::Array(e, n) => self.size(e).saturating_mul(n.unwrap_or(0)),
            Type::Vla(..) => 0,
            Type::Record(id) => self.record(*id).size,
            Type::Vector(e, n, _) => self.size(e) * *n as u64,
            Type::Const(t) | Type::Volatile(t) | Type::Aligned(t, _) | Type::Atomic(t) => self.size(t),
        }
    }

    /// The size no type reaches, as with clang: 2^61 bytes, whose bits a
    /// number of 64 bits does not count, or 2^32 on the targets of 32 bits.
    pub fn size_limit(&self) -> u64 {
        if self.pointer_size() == 4 { 1 << 32 } else { 1 << 61 }
    }

    /// Whether a structure or union of these members reaches
    /// [`Types::size_limit`], with a bit-field counted as its whole type.
    pub fn too_large(&self, union: bool, members: &[Member], packing: Packing) -> bool {
        let mut end = 0u128;
        let mut align = packing.align.max(1);
        for m in members {
            let step = self.member_align(m, packing);
            align = align.max(step);
            let size = m.width.map_or(self.size(&m.ty), |bits| u64::from(bits).div_ceil(8));
            let at = if union { 0 } else { end.next_multiple_of(u128::from(step.max(1))) };
            end = end.max(at + u128::from(size));
        }
        end.next_multiple_of(u128::from(align)) >= u128::from(self.size_limit())
    }

    /// The vector of `n` elements of type `elem`, aligned as clang aligns
    /// it on the target: to its size, at most [`Types::vector_align_cap`].
    pub fn vector_of(&self, elem: Type, n: u32) -> Type {
        let size = self.size(&elem) * n as u64;
        let align = match self.vector_align_cap {
            0 => size,
            cap => size.min(cap),
        };
        Type::Vector(Rc::new(elem), n, align.max(1) as u32)
    }

    pub fn align(&self, t: &Type) -> u64 {
        match t {
            Type::Void => 1,
            // What clang gives every function; its code may be aligned to
            // more ([`crate::ast::Unit::code_aligns`]).
            Type::Func(_) => 4,
            Type::Array(e, _) | Type::Vla(e, _) => self.align(e),
            Type::Record(id) => self.record(*id).align,
            Type::Vector(_, _, a) => *a as u64,
            Type::Const(t) | Type::Volatile(t) => self.align(t),
            Type::Aligned(t, a) => self.align(t).min(*a as u64),
            // To its size, on i686 too, as clang has it; the `_Complex`
            // numbers of more bytes than an atomic operation of the target
            // may have, as others.
            Type::Atomic(t) => match self.size(t).max(1) {
                n if n <= 8 || n == 16 && !self.atomic_align8 => n,
                _ => self.align(t),
            },
            t if t.is_wide_bitint() => {
                if self.bitint_align16 {
                    16
                } else {
                    8
                }
            }
            t => match self.size(t).max(1) {
                n if self.align_cap > 0 => n.min(self.align_cap),
                n => n,
            },
        }
    }

    /// Whether the size is known.
    pub fn is_complete(&self, t: &Type) -> bool {
        match t {
            Type::Void | Type::Func(_) => false,
            Type::Array(e, n) => n.is_some() && self.is_complete(e),
            Type::Vla(e, _) => self.is_complete(e),
            Type::Record(id) => self.record(*id).complete,
            Type::Const(t) | Type::Volatile(t) | Type::Aligned(t, _) => self.is_complete(t),
            _ => true,
        }
    }

    /// Whether an object of the type holds an `_Atomic` one: itself, its
    /// elements or its members.
    pub fn holds_atomic(&self, t: &Type) -> bool {
        match t {
            Type::Atomic(_) => true,
            Type::Array(e, _) | Type::Vla(e, _) => self.holds_atomic(e),
            Type::Record(id) => self.record(*id).fields.iter().any(|f| self.holds_atomic(&f.ty)),
            _ => false,
        }
    }

    /// Whether an object of the type is or holds an `_Atomic` number of 16
    /// bytes: where its operations are made of a compare-and-exchange, one
    /// that reads it writes it too, so that it may not be in read-only
    /// memory, `const` or not.
    pub fn holds_atomic_pair(&self, t: &Type) -> bool {
        match t.unqualified() {
            Type::Atomic(_) => self.size(t) == 16,
            Type::Array(e, _) => self.holds_atomic_pair(e),
            Type::Record(id) => self.record(*id).fields.iter().any(|f| self.holds_atomic_pair(&f.ty)),
            _ => false,
        }
    }

    /// Finds a member by name, in anonymous members too: the fields to go
    /// through, outermost first, and the member.
    pub fn find_field(&self, rec: u32, name: &str) -> Option<Vec<Field>> {
        for f in &self.record(rec).fields {
            match &f.name {
                Some(n) if &**n == name => return Some(vec![f.clone()]),
                None if f.bits.is_none() => {
                    if let Type::Record(inner) = f.ty
                        && let Some(mut path) = self.find_field(inner, name)
                    {
                        path.insert(0, f.clone());
                        return Some(path);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// The alignment of a member in its structure: that of its type, or
    /// more when it asks; what it asks alone when it is packed or the
    /// structure is. `#pragma pack` lowers it. In the Microsoft layout
    /// neither lowers what the member requires ([`Types::ms_required`]).
    fn member_align(&self, m: &Member, packing: Packing) -> u64 {
        let asked = m.align.max(1);
        if self.ms_layout {
            let mut a = self.member_type_align(m);
            if packing.pack > 0 {
                a = a.min(packing.pack);
            }
            if packing.packed || m.packed {
                a = 1;
            }
            return a.max(self.ms_required(m));
        }
        let natural = self.member_type_align(m);
        let a = if packing.packed || m.packed { asked } else { natural.max(asked) };
        if packing.pack > 0 { a.min(packing.pack) } else { a }
    }

    /// What a member requires in the Microsoft layout, as clang reckons
    /// it: what it asks (an attribute `aligned`, `_Alignas`), the
    /// alignment of the name of its type, and what the record it is (or
    /// the elements of its array are) requires ([`Types::required_aligns`]).
    fn ms_required(&self, m: &Member) -> u64 {
        let mut elem = &m.ty;
        while let Type::Array(e, _) = elem {
            elem = e;
        }
        let record = match elem {
            Type::Record(id) => self.required_aligns.get(id).copied().unwrap_or(1),
            _ => 1,
        };
        m.align.max(m.named_align.align).max(record).max(1)
    }

    /// The alignment of the type of a member, as the name of its type says
    /// ([`Types::named_align`]). In the Microsoft layout, as clang lays it
    /// out, a name only raises the alignment of a member of its type (the
    /// layout reads the type behind the name, then what the name requires
    /// above it: [`Types::ms_required`]), while an array of them takes the
    /// alignment of the name.
    fn member_type_align(&self, m: &Member) -> u64 {
        match m.named_align.align {
            0 => self.align(&m.ty),
            _ if self.ms_layout && m.ty.dims() <= m.named_align.dims => self.align(&m.ty),
            named => named,
        }
    }

    /// The alignment of an object or a member of type `t` declared with
    /// the name of a type that gives it `named` in place of that of `t`,
    /// below or above it: `typedef unsigned u32a
    /// __attribute__((aligned(1)))` makes a `u32a` and an array of them
    /// aligned to 1, a member of that type too (structures that hold one
    /// are laid out so, as GCC and clang lay them out), and its accesses
    /// say it.
    pub fn named_align(&self, t: &Type, named: NamedAlign) -> u64 {
        match named.on(t) {
            0 => self.align(t),
            a => a,
        }
    }

    /// The alignment a pointer to an object of type `t` (an element of an
    /// array declared so) declared with a name of a type that gives it
    /// `named` ([`Types::named_align`]) says of what it points to
    /// ([`Type::Aligned`]): `named` when it is below the alignment of `t`,
    /// else 0.
    pub fn named_below(&self, t: &Type, named: NamedAlign) -> u32 {
        let a = named.on(t);
        if a != 0 && t.takes_named_align() && a < self.align(t) { a as u32 } else { 0 }
    }

    /// Lays out a structure or a union and completes the record `id`.
    ///
    /// Bit-fields share a storage unit of their declared type. The System V
    /// layout packs them bit after bit, whatever their types, and starts a
    /// new unit only when a bit-field would cross a boundary of its type;
    /// the first bit-field of a unit has its lowest bits, or its highest on
    /// a big-endian target ([`Types::big_endian`]). In a packed structure,
    /// and under any `#pragma pack`, a bit-field crosses any boundary: it
    /// starts at the bit after the member before it. Where a type is aligned to less than
    /// its size (`long long` on i686), a bit-field that does not fit what
    /// is left of its type from the last boundary of its alignment starts
    /// at the next one, as GCC and clang have it, and its unit is the
    /// lowest one so aligned that holds it. The accesses take fewer bytes
    /// than a unit that has some of another member, or that runs past the
    /// end of the structure ([`Field::unit`]).
    /// The Microsoft layout ([`Types::ms_layout`]) gives each run of
    /// bit-fields whose declared types have one size a unit of that size:
    /// a bit-field of a type of another size, or one that does not fit what
    /// is left of the unit, starts a new unit, aligned as its type.
    pub fn layout(&mut self, id: u32, members: Vec<Member>, packing: Packing) {
        if self.ms_layout {
            return self.layout_ms(id, members, packing);
        }
        let union = self.record(id).union;
        let mut fields = vec![];
        let mut bit: u64 = 0;
        let mut size: u64 = 0;
        let mut align: u64 = packing.align.max(1);
        let mut natural: u64 = 1;
        // The bit-fields: their field, their first bit in the structure and
        // the bytes `from..to` that no other member has. Those of the run
        // that is not over start at `open`, and nothing is before `floor`.
        let mut runs: Vec<Run> = vec![];
        let (mut open, mut floor) = (0, 0);
        for m in members {
            let tsize = self.size(&m.ty);
            let talign = self.member_align(&m, packing);
            let type_align = self.member_type_align(&m);
            let capped = type_align < tsize;
            let Member { name, ty, width, volatile, quals, named_align, .. } = m;
            if union {
                bit = 0;
            }
            match width {
                Some(w) => {
                    let unit = tsize * 8;
                    // `#pragma pack` lets them cross any boundary, whatever
                    // it says.
                    let tight = packing.packed || m.packed || packing.pack != 0;
                    // What a bit-field does not cross: a boundary of its
                    // type.
                    let step = if capped { type_align * 8 } else { unit };
                    if self.unnamed_bits_align {
                        // One of width 0 as its type, packed or not.
                        let own = if w == 0 { type_align } else { talign };
                        align = align.max(own);
                        natural = natural.max(own);
                    }
                    if w == 0 {
                        bit = bit.next_multiple_of(step);
                        size = size.max(bit / 8);
                        // What follows is another place in memory.
                        floor = if union { 0 } else { bit / 8 };
                        runs[open..].iter_mut().for_each(|r| r.to = floor);
                        open = runs.len();
                        continue;
                    }
                    if !tight && bit % step + w as u64 > unit {
                        bit = bit.next_multiple_of(step);
                    }
                    let mut offset = if tight { bit / 8 } else { bit / step * (step / 8) };
                    if capped && !tight {
                        offset = (bit + w as u64).saturating_sub(unit).div_ceil(step) * (step / 8);
                    }
                    // The bits in the order of memory; a big-endian unit
                    // has its first bit at the top.
                    let first = (bit - offset * 8) as u32;
                    runs.push(Run { field: fields.len(), first: bit, from: floor, to: 0 });
                    let low = if self.big_endian { (unit as u32).saturating_sub(first + w) } else { first };
                    fields.push(Field {
                        name: name.clone(),
                        ty,
                        offset,
                        bits: Some((low, w)),
                        unit: None,
                        volatile,
                        quals,
                        named_align,
                    });
                    bit += w as u64;
                    if name.is_some() {
                        align = align.max(talign);
                        natural = natural.max(talign);
                    }
                }
                None => {
                    bit = bit.next_multiple_of(talign * 8);
                    if !union {
                        runs[open..].iter_mut().for_each(|r| r.to = bit / 8);
                        open = runs.len();
                        floor = bit / 8 + tsize;
                    }
                    fields.push(Field {
                        name,
                        ty,
                        offset: bit / 8,
                        bits: None,
                        unit: None,
                        volatile,
                        quals,
                        named_align,
                    });
                    bit += tsize * 8;
                    align = align.max(talign);
                    natural = natural.max(talign);
                }
            }
            size = size.max(bit.div_ceil(8));
        }
        let size = size.next_multiple_of(align);
        runs[open..].iter_mut().for_each(|r| r.to = size);
        for run in runs {
            let field: &mut Field = &mut fields[run.field];
            let bytes = self.size(&field.ty);
            let Some((low, width)) = field.bits else { continue };
            let last = run.first + u64::from(width);
            let whole = field.offset >= run.from
                && field.offset + bytes <= run.to
                && field.offset * 8 <= run.first
                && last <= (field.offset + bytes) * 8;
            if whole {
                field.unit = Some(BitUnit { offset: field.offset, bytes: bytes as u32, low, width });
                continue;
            }
            // Fewer bytes: an aligned integer that has the bit-field and
            // no other member, or the bytes that have it.
            let (at, end) = (run.first / 8, last.div_ceil(8));
            let aligned = [1, 2, 4, 8].into_iter().map(|n| (at / n * n, n));
            let (offset, bytes) = aligned
                .filter(|&(at, n)| at >= run.from && at + n >= end && at + n <= run.to)
                .chain([(at, end - at)])
                .next()
                .expect("the last one");
            let first = (run.first - offset * 8) as u32;
            let low = if self.big_endian { (bytes as u32 * 8).saturating_sub(first + width) } else { first };
            field.unit = Some(BitUnit { offset, bytes: bytes as u32, low, width });
        }
        let r = &mut self.records[id as usize];
        r.fields = fields;
        r.align = align;
        r.natural_align = natural;
        r.size = size;
        r.complete = true;
    }

    /// The layout of the Microsoft compiler, see [`Types::layout`]. A
    /// bit-field of width zero ends the unit of the bit-fields before it and
    /// aligns what follows as its type; anywhere else it does nothing. In a
    /// union, bit-fields do not raise the alignment. A structure without
    /// members takes 4 bytes.
    fn layout_ms(&mut self, id: u32, members: Vec<Member>, packing: Packing) {
        let union = self.record(id).union;
        let mut fields = vec![];
        let mut size: u64 = 0;
        let mut align: u64 = packing.align.max(1);
        // The unit of the last bit-field: its size in bytes and the bits
        // left in it; `None` after any other member.
        let mut unit: Option<(u64, u64)> = None;
        // What the record requires of the places it is a member of
        // ([`Types::required_aligns`]): bit-fields add nothing.
        let mut required = packing.align.max(1);
        for m in members {
            let tsize = self.size(&m.ty);
            let talign = self.member_align(&m, packing);
            if m.width.is_none() {
                required = required.max(self.ms_required(&m));
            }
            let Member { name, ty, width, volatile, quals, named_align, .. } = m;
            match width {
                Some(0) => {
                    if unit.take().is_some() {
                        if union {
                            size = size.max(tsize);
                        } else {
                            size = size.next_multiple_of(talign);
                            align = align.max(talign);
                        }
                    }
                }
                Some(w) => {
                    let w = w as u64;
                    if let (false, Some((usize, left))) = (union, unit)
                        && usize == tsize
                        && w <= left
                    {
                        let bit = (tsize * 8 - left) as u32;
                        let bits = Some((bit, w as u32));
                        fields.push(Field {
                            name,
                            ty,
                            offset: size - tsize,
                            bits,
                            unit: None,
                            volatile,
                            quals,
                            named_align,
                        });
                        unit = Some((usize, left - w));
                        continue;
                    }
                    unit = Some((tsize, tsize * 8 - w));
                    if union {
                        fields.push(Field {
                            name,
                            ty,
                            offset: 0,
                            bits: Some((0, w as u32)),
                            unit: None,
                            volatile,
                            quals,
                            named_align,
                        });
                        size = size.max(tsize);
                    } else {
                        let offset = size.next_multiple_of(talign);
                        fields.push(Field {
                            name,
                            ty,
                            offset,
                            bits: Some((0, w as u32)),
                            unit: None,
                            volatile,
                            quals,
                            named_align,
                        });
                        size = offset + tsize;
                        align = align.max(talign);
                    }
                }
                None => {
                    unit = None;
                    let offset = if union { 0 } else { size.next_multiple_of(talign) };
                    fields.push(Field { name, ty, offset, bits: None, unit: None, volatile, quals, named_align });
                    size = size.max(offset + tsize);
                    align = align.max(talign);
                }
            }
        }
        if size == 0 {
            size = 4;
        }
        if required > 1 {
            self.required_aligns.insert(id, required);
        } else {
            self.required_aligns.remove(&id);
        }
        // No other member is in a unit.
        for f in &mut fields {
            f.whole_unit(self.size(&f.ty));
        }
        let r = &mut self.records[id as usize];
        r.fields = fields;
        r.align = align;
        r.natural_align = align;
        r.size = size.next_multiple_of(align);
        r.complete = true;
    }

    /// Whether `t` is `nullptr_t`, the type of `nullptr` (C23): a pointer to
    /// a structure of its own, which nothing else points to.
    pub fn is_nullptr(&self, t: &Type) -> bool {
        matches!((t, self.nullptr_record), (Type::Ptr(p), Some(id)) if **p == Type::Record(id))
    }

    /// A readable name of a type, for messages.
    pub fn name(&self, t: &Type) -> String {
        if self.is_nullptr(t) {
            return "nullptr_t".into();
        }
        let at = t;
        match t {
            Type::Void => "void".into(),
            Type::Int(k, s, which) => {
                let base = match k {
                    IntKind::Bool => return "_Bool".into(),
                    IntKind::Char if *which == PLAIN_CHAR => return "char".into(),
                    IntKind::Char if *s => return "signed char".into(),
                    IntKind::Char => "char",
                    IntKind::Short => "short",
                    IntKind::Int => "int",
                    IntKind::Long32 | IntKind::Long => "long",
                    IntKind::LongLong => "long long",
                    IntKind::Int128 => "__int128",
                    IntKind::BitInt(n) => &format!("_BitInt({n})"),
                };
                if *s { base.into() } else { format!("unsigned {base}") }
            }
            Type::Half(false) => "_Float16".into(),
            Type::Half(true) => "__fp16".into(),
            Type::Float => "float".into(),
            Type::Double(false) => "double".into(),
            Type::Double(true) => "long double".into(),
            Type::Float128 => "_Float128".into(),
            Type::Ptr(p) => match &**p {
                Type::Func(f) => format!("{} (*)({})", self.name(&f.ret), self.params(f)),
                p => format!("{} *", self.name(p)),
            },
            // The lengths of an array of arrays, the outer one first.
            Type::Array(..) | Type::Vla(..) => {
                let (mut lengths, mut e) = (String::new(), t);
                loop {
                    e = match e {
                        Type::Array(e, Some(n)) => {
                            lengths.push_str(&format!("[{n}]"));
                            e
                        }
                        Type::Array(e, None) => {
                            lengths.push_str("[]");
                            e
                        }
                        Type::Vla(e, _) => {
                            lengths.push_str("[*]");
                            e
                        }
                        _ => break,
                    };
                }
                format!("{}{lengths}", self.name(e))
            }
            Type::Func(f) => {
                let conv = match f.conv {
                    ryvex_ir::Conv::Win64 => " __attribute__((ms_abi))",
                    ryvex_ir::Conv::SysV => " __attribute__((sysv_abi))",
                    ryvex_ir::Conv::Regparm(1) => " __attribute__((regparm(1)))",
                    ryvex_ir::Conv::Regparm(2) => " __attribute__((regparm(2)))",
                    ryvex_ir::Conv::Regparm(_) => " __attribute__((regparm(3)))",
                    _ => "",
                };
                format!("{} ({}){conv}", self.name(&f.ret), self.params(f))
            }
            Type::Record(_) if let Some(part) = t.complex_part() => format!("_Complex {}", self.name(part)),
            Type::Record(id) => {
                let r = self.record(*id);
                let kw = if r.union { "union" } else { "struct" };
                match &r.tag {
                    Some(t) => format!("{kw} {t}"),
                    None => format!("{kw} <anonymous>"),
                }
            }
            // The qualifiers of a pointer and of an array of pointers come
            // after it.
            Type::Const(t) | Type::Volatile(t) => {
                let word = if matches!(at, Type::Const(_)) { "const" } else { "volatile" };
                match t.unqualified() {
                    Type::Ptr(_) => format!("{} {word}", self.name(t)),
                    _ => format!("{word} {}", self.name(t)),
                }
            }
            Type::Atomic(t) => format!("_Atomic({})", self.name(t)),
            Type::Aligned(t, a) => format!("{} __attribute__((aligned({a})))", self.name(t)),
            Type::Vector(e, n, _) => {
                format!("{} __attribute__((vector_size({})))", self.name(e), self.size(e) * *n as u64)
            }
        }
    }

    fn params(&self, f: &FuncType) -> String {
        let mut v: Vec<String> = f.params.iter().map(|p| self.name(p)).collect();
        if f.variadic {
            v.push("...".into());
        }
        if v.is_empty() && f.prototyped {
            v.push("void".into());
        }
        v.join(", ")
    }

    /// Whether two types are compatible (C17 6.2.7), their own qualifiers
    /// aside: what their pointers point to has the same qualifiers (but
    /// `restrict`, which a type does not keep), two enumerations are not
    /// compatible, and an unprototyped function matches any.
    pub fn compatible(&self, a: &Type, b: &Type) -> bool {
        self.compatible_as(a, b, true)
    }

    /// Whether two types, of pointers as a rule, name functions of
    /// different conventions ([`FuncType::conv`]) at the same place.
    pub fn differ_by_convention(&self, a: &Type, b: &Type) -> bool {
        match (a.unqualified(), b.unqualified()) {
            (Type::Ptr(x), Type::Ptr(y))
            | (Type::Atomic(x), Type::Atomic(y))
            | (Type::Array(x, _) | Type::Vla(x, _), Type::Array(y, _) | Type::Vla(y, _)) => {
                self.differ_by_convention(x, y)
            }
            (Type::Func(f), Type::Func(g)) => {
                let mut params = f.params.iter().zip(&g.params);
                f.conv != g.conv
                    || self.differ_by_convention(&f.ret, &g.ret)
                    || params.any(|(x, y)| self.differ_by_convention(x, y))
            }
            _ => false,
        }
    }

    /// As [`Types::compatible`], but neither the qualifiers nor the
    /// enumerations are compared: what the declarations of one name are
    /// checked with, the headers of a system and the functions the compiler
    /// knows included.
    pub fn compatible_loosely(&self, a: &Type, b: &Type) -> bool {
        self.compatible_as(a, b, false)
    }

    fn compatible_as(&self, a: &Type, b: &Type, strict: bool) -> bool {
        let compatible = |x: &Type, y: &Type| self.compatible_as(x, y, strict);
        match (a.unqualified(), b.unqualified()) {
            (Type::Ptr(x), Type::Ptr(y)) => {
                // An enumeration and its integer type are compatible, but
                // GCC and clang do not see it through qualifiers.
                let same = |x: &Type, y: &Type| match (x.unqualified(), y.unqualified()) {
                    (Type::Int(_, _, e), Type::Int(_, _, f)) => e == f || x.cv() == Cv::NONE,
                    _ => true,
                };
                (!strict || x.cv() == y.cv() && same(x, y)) && compatible(x, y)
            }
            (Type::Atomic(x), Type::Atomic(y)) => compatible(x, y),
            (Type::Array(x, n), Type::Array(y, m)) => compatible(x, y) && (n.is_none() || m.is_none() || n == m),
            (Type::Vla(x, _), Type::Array(y, _) | Type::Vla(y, _)) | (Type::Array(x, _), Type::Vla(y, _)) => {
                compatible(x, y)
            }
            (Type::Func(f), Type::Func(g)) => {
                f.conv == g.conv
                    && compatible(&f.ret, &g.ret)
                    && (!f.prototyped && (!strict || takes_promoted(g))
                        || !g.prototyped && (!strict || takes_promoted(f))
                        || (f.variadic == g.variadic
                            && f.params.len() == g.params.len()
                            && f.params.iter().zip(&g.params).all(|(x, y)| {
                                compatible(x, y)
                                    || self.through_member(x, y, strict)
                                    || self.through_member(y, x, strict)
                            })))
            }
            // An enumeration, before its definition and after.
            (Type::Int(_, _, e), Type::Int(_, _, f)) if e == f && *e != 0 && *e != PLAIN_CHAR => true,
            // `char` is no other type, an enumeration no other enumeration.
            (Type::Int(_, _, e), Type::Int(_, _, f))
                if strict && e != f && ((*e != 0 && *f != 0) || *e == PLAIN_CHAR || *f == PLAIN_CHAR) =>
            {
                false
            }
            (a, b) => a == b,
        }
    }

    /// Whether `x`, the type of a parameter, is a transparent union with a
    /// member of the type `y`: a function may be declared with either, as
    /// with GCC and clang.
    fn through_member(&self, x: &Type, y: &Type, strict: bool) -> bool {
        let Type::Record(id) = x.unqualified() else { return false };
        self.transparent.contains(id) && self.record(*id).fields.iter().any(|f| self.compatible_as(&f.ty, y, strict))
    }

    /// The type of `c ? a : b` for two pointers to `a` and to `b`, neither
    /// of them a null pointer constant (C17 6.5.15p6): a pointer to what both
    /// point to, with the qualifiers of both, to `void` when one of them
    /// points to `void`, and as clang has it when they are not compatible.
    pub fn common_pointer(&self, a: &Type, b: &Type) -> Type {
        let (Type::Ptr(x), Type::Ptr(y)) = (a, b) else { return a.clone() };
        let cv = x.cv().or(y.cv());
        let (to, other) = (x.unqualified(), y.unqualified());
        if to.is_void() || other.is_void() || !self.compatible(to, other) {
            return Type::ptr_to(Type::Void, cv);
        }
        let align = [a, b].iter().filter_map(|p| p.pointee_align()).min().unwrap_or(0);
        Type::ptr_to_aligned(self.composite(to, other), cv, align)
    }

    /// The composite type of two compatible types (C17 6.2.7p3): the array
    /// whose size is known, the function that has a prototype.
    fn composite(&self, a: &Type, b: &Type) -> Type {
        match (a, b) {
            (Type::Array(x, n), Type::Array(y, m)) => Type::Array(Rc::new(self.composite(x, y)), n.or(*m)),
            (Type::Array(_, None), Type::Vla(..)) => b.clone(),
            (Type::Func(f), Type::Func(g)) if !f.prototyped && g.prototyped => b.clone(),
            _ => a.clone(),
        }
    }
}

/// Whether a function may be called without its prototype: with a fixed
/// number of arguments, each of a type that the default promotions leave as
/// it is (C17 6.7.6.3p15).
fn takes_promoted(f: &FuncType) -> bool {
    !f.prototyped
        || !f.variadic
            && f.params.iter().all(|p| match p.unqualified() {
                Type::Int(k, ..) => *k >= IntKind::Int,
                Type::Float | Type::Half(_) => false,
                _ => true,
            })
}

/// The integer promotions: types narrower than `int` become `int`, and an
/// enumeration its integer type.
pub fn promote(t: &Type) -> Type {
    match t {
        Type::Int(k, _, _) if *k < IntKind::Int => INT,
        Type::Int(k, signed, _) => Type::int(*k, *signed),
        t => t.clone(),
    }
}

/// The type of an operation on two numbers of which one at least is
/// `_Complex`: the parts have the common type of the parts of both, where
/// clang does not promote the parts of a `_Complex` integer, but the
/// other operand when it is a real one. None for a `_Complex` integer and a
/// `_Float16`, whose type is a `_Complex _Float16`.
pub fn common_complex(a: &Type, b: &Type) -> Option<Type> {
    let part = |t: &Type| t.complex_part().cloned().unwrap_or_else(|| promote(t));
    let (pa, pb) = (part(a), part(b));
    let common = match (&pa, &pb) {
        _ if pa.is_float() || pb.is_float() => common(&pa, &pb),
        _ if pa.identical(&pb) => pa,
        (Type::Int(ka, sa, _), Type::Int(kb, sb, _)) => {
            // The type of the higher rank, or of the lower one without a
            // sign where the other cannot hold its values.
            let ((high, sh), (low, sl)) =
                if ka.rank() >= kb.rank() { ((*ka, *sa), (*kb, *sb)) } else { ((*kb, *sb), (*ka, *sa)) };
            let unsigned = !sh || !sl && low.width() == high.width();
            Type::int(high, !unsigned)
        }
        _ => pa,
    };
    Type::complex(&common)
}

/// The common type of the usual arithmetic conversions.
pub fn common(a: &Type, b: &Type) -> Type {
    match (a, b) {
        (Type::Float128, _) | (_, Type::Float128) => Type::Float128,
        (Type::Double(x), Type::Double(y)) => Type::Double(*x || *y),
        (Type::Double(x), _) | (_, Type::Double(x)) => Type::Double(*x),
        (Type::Float, _) | (_, Type::Float) => Type::Float,
        // `__fp16` is a `float` in every operation.
        (Type::Half(true), _) | (_, Type::Half(true)) => Type::Float,
        (Type::Half(false), _) | (_, Type::Half(false)) => HALF,
        _ => {
            let (a, b) = (promote(a), promote(b));
            let (Type::Int(ka, sa, _), Type::Int(kb, sb, _)) = (&a, &b) else { return a };
            let (ra, rb) = (ka.rank(), kb.rank());
            if sa == sb {
                return if ra >= rb { a.clone() } else { b.clone() };
            }
            let (s, u, rs, ru) = if *sa { (&a, &b, ra, rb) } else { (&b, &a, rb, ra) };
            let (Type::Int(ks, _, _), Type::Int(ku, _, _)) = (s, u) else { unreachable!("integers") };
            if ru >= rs {
                u.clone()
            } else if ks.width() == ku.width() {
                // A 32-bit long does not hold every unsigned int, nor a long
                // long every unsigned long of 64 bits (nor an int every
                // unsigned _BitInt(32)): the unsigned type of the rank of
                // the signed one.
                Type::int(*ks, false)
            } else {
                // The signed type is wider: it holds every value of the other.
                s.clone()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(t: &mut Types, union: bool, members: Vec<(&str, Type, Option<u32>)>) -> u32 {
        let id = t.records.len() as u32;
        t.records.push(Record {
            tag: None,
            union,
            fields: vec![],
            size: 0,
            align: 1,
            natural_align: 1,
            complete: false,
        });
        let members = members.into_iter().map(|(n, ty, width)| Member { width, ..Member::new(Some(n.into()), ty) });
        t.layout(id, members.collect(), Packing::default());
        id
    }

    #[test]
    fn struct_layout() {
        let mut t = Types::default();
        let s = record(&mut t, false, vec![("c", Type::char_type(true), None), ("d", DOUBLE, None), ("i", INT, None)]);
        let r = t.record(s);
        assert_eq!((r.size, r.align), (24, 8));
        assert_eq!(r.fields.iter().map(|f| f.offset).collect::<Vec<_>>(), [0, 8, 16]);
        let u = record(&mut t, true, vec![("c", Type::char_type(true), None), ("l", LONG, None)]);
        assert_eq!((t.record(u).size, t.record(u).align), (8, 8));
    }

    #[test]
    fn the_layout_of_i686() {
        let mut t = Types { ilp32: true, align_cap: 4, ..Types::default() };
        let ll = Type::int(IntKind::LongLong, true);
        let layout = |t: &mut Types, members: Vec<(&str, Type, Option<u32>)>| {
            let id = t.records.len() as u32;
            t.records.push(Record {
                tag: None,
                union: false,
                fields: vec![],
                size: 0,
                align: 1,
                natural_align: 1,
                complete: false,
            });
            let members = members.into_iter().map(|(n, ty, width)| Member { width, ..Member::new(Some(n.into()), ty) });
            t.layout(id, members.collect(), Packing::default());
            let r = t.record(id);
            (
                r.size,
                r.align,
                r.fields.iter().map(|f| (f.place(), f.unit.map(|u| (u.bytes, u.low)))).collect::<Vec<_>>(),
            )
        };
        // `long long`, `double` and pointers: aligned to 4 bytes.
        let s = layout(&mut t, vec![("c", Type::char_type(true), None), ("l", ll.clone(), None), ("d", DOUBLE, None)]);
        assert_eq!((s.0, s.1, s.2[1].0, s.2[2].0), (20, 4, 4, 12));
        assert_eq!((t.size(&Type::ptr(INT)), t.align(&Type::ptr(INT))), (4, 4));
        // A bit-field of `long long` does not cross a boundary of 4 bytes
        // when it does not fit the 8 bytes from the last one: as clang,
        // `int a : 30; long long b : 40;` takes 12 bytes, `b` from bit 32.
        let s = layout(&mut t, vec![("a", INT, Some(30)), ("b", ll.clone(), Some(40))]);
        assert_eq!((s.0, s.1, s.2[1]), (12, 4, (4, Some((8, 0)))));
        let s = layout(
            &mut t,
            vec![("c", Type::char_type(true), None), ("x", ll.clone(), Some(3)), ("y", ll.clone(), Some(40))],
        );
        // Not in one unit with `c`: the bytes that have them alone.
        assert_eq!((s.0, s.2[1], s.2[2]), (8, (1, Some((1, 0))), (1, Some((6, 3)))));
        // Its unit of 8 bytes would run past the end of a structure of 4.
        assert_eq!(layout(&mut t, vec![("b", ll, Some(3))]).2[0], (0, Some((1, 0))));
    }

    #[test]
    fn bit_fields_of_the_microsoft_compiler() {
        let mut t = Types { ms_layout: true, ..Types::default() };
        let char = || Type::char_type(true);
        let layout = |t: &mut Types, members: Vec<(&str, Type, Option<u32>)>| {
            let id = record(t, false, members);
            let r = t.record(id);
            (r.size, r.align, r.fields.iter().map(|f| f.offset).collect::<Vec<_>>())
        };
        // Bit-fields share a unit only with those of a type of the same
        // size: `char a : 3; int b : 5; char c;` takes three units.
        let mixed = layout(&mut t, vec![("a", char(), Some(3)), ("b", INT, Some(5)), ("c", char(), None)]);
        assert_eq!(mixed, (12, 4, vec![0, 4, 8]));
        // Of the same type, they share one; a field that does not fit
        // starts the next.
        let same = layout(&mut t, vec![("a", INT, Some(3)), ("b", INT, Some(5)), ("c", char(), None)]);
        assert_eq!(same, (8, 4, vec![0, 0, 4]));
        let full = layout(&mut t, vec![("a", INT, Some(3)), ("b", INT, Some(30)), ("c", char(), None)]);
        assert_eq!(full, (12, 4, vec![0, 4, 8]));
        // The unit is whole even when few bits are used.
        let wide = layout(&mut t, vec![("a", Type::int(IntKind::LongLong, true), Some(3)), ("c", char(), None)]);
        assert_eq!(wide, (16, 8, vec![0, 8]));
        // `long` has 4 bytes there.
        assert_eq!((t.size(&Type::int(IntKind::Long32, true)), t.align(&Type::int(IntKind::Long32, false))), (4, 4));
        // A union is not aligned by its bit-fields.
        let u = record(&mut t, true, vec![("a", Type::int(IntKind::LongLong, true), Some(3)), ("b", char(), None)]);
        assert_eq!((t.record(u).size, t.record(u).align), (8, 1));
    }

    #[test]
    fn bit_fields() {
        let mut t = Types::default();
        let s = record(
            &mut t,
            false,
            vec![
                ("a", UINT, Some(3)),
                ("b", UINT, Some(30)),
                ("c", Type::char_type(true), None),
                ("d", Type::int(IntKind::Short, false), Some(4)),
            ],
        );
        let r = t.record(s);
        assert_eq!(r.fields[0].bits, Some((0, 3)));
        // b does not fit beside a in one unsigned: it starts the next one.
        assert_eq!((r.fields[1].offset, r.fields[1].bits), (4, Some((0, 30))));
        // b leaves 2 bits of its unit, c takes the next byte.
        assert_eq!(r.fields[2].offset, 8);
        assert_eq!((r.fields[3].offset, r.fields[3].bits), (8, Some((8, 4))));
        assert_eq!((r.size, r.align), (12, 4));
    }

    #[test]
    fn bit_fields_of_a_big_endian_target() {
        let mut t = Types { big_endian: true, ..Types::default() };
        let s = record(
            &mut t,
            false,
            vec![
                ("a", UINT, Some(3)),
                ("b", UINT, Some(30)),
                ("c", Type::char_type(true), None),
                ("d", Type::int(IntKind::Short, false), Some(4)),
            ],
        );
        let r = t.record(s);
        // The same units at the same offsets, filled from the top.
        assert_eq!((r.fields[0].offset, r.fields[0].bits), (0, Some((29, 3))));
        assert_eq!((r.fields[1].offset, r.fields[1].bits), (4, Some((2, 30))));
        assert_eq!(r.fields[2].offset, 8);
        assert_eq!((r.fields[3].offset, r.fields[3].bits), (8, Some((4, 4))));
        assert_eq!((r.size, r.align), (12, 4));
    }

    #[test]
    fn arithmetic_conversions() {
        let uc = Type::char_type(false);
        assert_eq!(promote(&uc), INT);
        assert_eq!(common(&INT, &UINT), UINT);
        assert_eq!(common(&UINT, &LONG), LONG);
        assert_eq!(common(&LONG, &Type::int(IntKind::LongLong, false)), Type::int(IntKind::LongLong, false));
        assert_eq!(common(&ULONG, &Type::int(IntKind::LongLong, true)), Type::int(IntKind::LongLong, false));
        assert_eq!(common(&LONG, &Type::int(IntKind::LongLong, true)), Type::int(IntKind::LongLong, true));
        assert_eq!(common(&Type::Float, &LONG), Type::Float);
        assert_eq!(common(&Type::Float, &DOUBLE), DOUBLE);
        assert_eq!(common(&Type::int(IntKind::Short, true), &uc), INT);
        let (i128, u128) = (Type::int(IntKind::Int128, true), Type::int(IntKind::Int128, false));
        assert_eq!(common(&i128, &ULONG), i128);
        assert_eq!(common(&u128, &LONG), u128);
        assert_eq!(common(&i128, &u128), u128);
        assert_eq!(common(&i128, &DOUBLE), DOUBLE);
        assert_eq!(promote(&i128), i128);
    }
}
