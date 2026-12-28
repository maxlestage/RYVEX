//! How the parameters and results of LLVM functions become those of RYVEX
//! functions, for the calling convention of each target.
//!
//! The front-end has already lowered the C calling convention: a structure
//! passed in registers arrives as scalars (`i64 %s.coerce0, i64 %s.coerce1`) or
//! as a small aggregate (`[2 x i64]`, `{ double, double }`), each of whose
//! scalars takes a register; a structure passed in memory is a pointer marked
//! `byval(T)`, whose bytes the caller copies into the stack arguments. RYVEX's
//! backends place scalar arguments as the C convention does, so most
//! signatures map one scalar to one parameter.
//!
//! The stack has no place of its own in a RYVEX signature: a parameter goes to
//! the stack when the registers of its class are taken. To put `byval` bytes on
//! the stack, the signature is reordered: the arguments that go to registers
//! first, then dummy parameters filling the registers left, then the words of
//! the stack in order.
//!
//! The values that no front-end of C writes follow what LLVM does, the same
//! way for every function and every call, so that those of a module, those
//! of another and a pointer to either agree:
//!
//! - an aggregate is its scalars, each passed as an argument of its own
//!   ([`parts`]), but for the types a convention keeps together;
//! - a result of more parts than the convention has registers goes through
//!   memory, whose address the caller gives first ([`through_memory`]);
//! - an integer too wide for two registers goes by its address on RISC-V,
//!   LoongArch and s390x ([`by_address`]);
//! - what LLVM does otherwise, or not the same way in a caller and in a
//!   callee, is refused between two modules ([`unlike_llvm`]).
//!
//! What each convention adds ([`Abi`]):
//!
//! - x86-64 System V and AArch64 pass a vector of 16 bytes (`<4 x
//!   float>`, `<16 x i8>`...) whole, in one register of SSE or of NEON, or
//!   on the stack aligned to 16: a vector of the IR, which their backends
//!   place so ([`Pass::Whole`], [`RetForm::Whole`]), a variable one too;
//!   but for a variable argument on macOS, and on Windows on ARM64 for any
//!   argument of a function with variable arguments. Windows on x86-64 has such a vector of the IR too,
//!   named or variable, which its backend passes by the address of a copy
//!   and returns in xmm0, as the convention passes an `__m128`. On x86-64
//!   System V a vector of 32 bytes (`<8 x float>`...) is whole in a ymm
//!   register for a module built for AVX; without, it is a result in xmm0
//!   and xmm1 ([`RetForm::Halves`]), and an argument `byval` in memory;
//! - AArch64 passes a vector of 8 bytes (`<2 x float>`, `<8 x i8>`, `<1 x
//!   i64>`...) in the low half of a vector register, a `d` register, as
//!   the `f64` of its bits, then in 8 bytes of the stack; and a homogeneous
//!   aggregate of one to four vectors of one size, 8 or 16 bytes, in as
//!   many vector registers in a row, else whole on the stack
//!   ([`Pass::Neon`], [`RetForm::Neon`]). On Linux a variable one of
//!   vectors of 8 bytes is placed so too;
//! - Windows gives every argument one position, in a register or on the
//!   stack: a function with variable arguments reads the positions after its
//!   named parameters as 8-byte words, and `byval` is the address of a copy
//!   (as on LoongArch and s390x). A vector of 16 bytes (`<2 x i64>` is how
//!   clang returns an `__int128`) is a result whole in xmm0, as the two
//!   `f64` of its quadwords, one of 32 bytes in xmm0 and xmm1
//!   ([`RetForm::Xmm`]); as an argument, each 16 bytes of a vector are the
//!   address of a copy, in a position of their own ([`Pass::Vector`]). A
//!   vector of 16 bytes of the lanes of the IR is a vector of the IR
//!   instead, a named argument or a variable one (see above);
//! - macOS on Apple Silicon passes every variable argument on the stack, 8
//!   bytes each (an `i128` at a multiple of 16): a call fills the registers left with dummy arguments first,
//!   unless the backend is told which arguments are variable (a call by name
//!   to a function of another module, see [`crate::Imported::variadic`]);
//! - AArch64 keeps whole, in registers or on the stack, a value clang
//!   passes as an array, and an `i128` ([`settle`]);
//! - Windows on ARM64 is AAPCS64 but for the functions with variable
//!   arguments: every argument of a call to one, the named ones too, is in
//!   x0 to x7 then in 8-byte words of the stack, floats as their bits
//!   ([`Pass::FloatAsInt`]), and such a function finds them so. The
//!   address of a `sret` result is in x8, unless it is `inreg` (a method of
//!   C++), where it is a pointer like the others;
//! - LoongArch passes as RISC-V does;
//! - PowerPC64 (ELFv2, of either byte order) and MIPS64 (n64) give each
//!   argument a doubleword, the first eight in registers: `byval` bytes are
//!   doublewords like the others, and variable floats travel as integers.
//!   On big-endian MIPS an `inreg` integer narrower than its register (a
//!   piece of a structure) is in the upper bits;
//! - SPARC64 (V9) does too, with six integer registers and a float register
//!   for each of the first sixteen doublewords; there an `i32` or a `float`
//!   marked `inreg` (a piece of a structure) takes half a doubleword, and
//!   two of them share one ([`halves`]), among the results too
//!   ([`RetForm::Packed`]); a `float` and an `i32` in one are refused, the
//!   IR telling no `int` from padding there. A structure larger than 16 bytes comes as a
//!   plain pointer, and variable floats as integers;
//! - s390x has five integer and four float registers, and a `va_list` of
//!   four fields;
//! - PowerPC64, s390x and SPARC64 extend an `unsigned int` (`zeroext i32`)
//!   to the whole register; everywhere but on the three targets imported
//!   first, a result narrower than `int` is extended as its attribute says.

use crate::Error;
use crate::layout::{Layout, Leaf, container, show};
use crate::llvm::{ParamAttrs, Ty};
use ryvex_codegen::{Arch, Os, Target};
use ryvex_ir::{ByteOrder, Lane, Type};

/// The calling convention a front-end lowered a module for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Abi {
    /// System V on x86-64: Linux and macOS.
    SysV,
    /// The Microsoft convention of x86-64.
    Win64,
    /// AAPCS64, as Linux follows it.
    Aapcs64,
    /// AAPCS64 as macOS changes it.
    Apple64,
    /// AAPCS64 as Windows changes it: the functions with variable arguments
    /// take every argument in integer registers and words of the stack.
    WinA64,
    /// RISC-V LP64D.
    Lp64d,
    /// LoongArch LP64D.
    La64,
    /// PowerPC64 ELFv2.
    Elfv2,
    /// MIPS n64, of either byte order.
    N64,
    /// The ELF convention of s390x.
    S390x,
    /// SPARC V9, 64 bits.
    V9,
    /// System V on i386 (i686 Linux): see [`crate::abi32`].
    I386,
    /// RISC-V ILP32D.
    Ilp32d,
    /// AAPCS-VFP, the hard-float EABI of ARMv7 Linux.
    AapcsVfp,
    /// The base standard of AAPCS for every function, the floats in the
    /// integer registers and on the stack: ARMv7 Android (`armeabi-v7a`,
    /// clang's `-mfloat-abi=softfp`), whose IR keeps `float` and `double`
    /// arguments for the backend to place so.
    AapcsSoftfp,
    /// The C convention of WebAssembly: every scalar is a parameter of its
    /// own type, whatever its place; `byval` is the address of a copy, a
    /// result of several scalars goes through memory, and the variable
    /// arguments are in a buffer of the caller, whose address is the last
    /// parameter ([`buffer`]).
    Wasm,
}

impl Abi {
    /// The convention of a target; `None` when LLVM IR is not imported for it.
    pub fn of(target: Target) -> Option<Abi> {
        // FreeBSD has the conventions of Linux on the architectures RYVEX
        // compiles for there.
        if target.is_freebsd() {
            let supported = ryvex_codegen::freebsd::supported(target.arch);
            return supported.then(|| Target::new(target.arch, Os::Linux)).and_then(Abi::of);
        }
        Some(match (target.arch, target.os) {
            (Arch::X86_64, Os::Linux | Os::Macos) => Abi::SysV,
            (Arch::X86_64, Os::Windows) => Abi::Win64,
            (Arch::Aarch64, Os::Linux) => Abi::Aapcs64,
            (Arch::Aarch64, Os::Macos) => Abi::Apple64,
            (Arch::Aarch64, Os::Windows) => Abi::WinA64,
            (Arch::Riscv64, Os::Linux) => Abi::Lp64d,
            (Arch::Loongarch64, Os::Linux) => Abi::La64,
            (Arch::Ppc64le | Arch::Ppc64, Os::Linux) => Abi::Elfv2,
            (Arch::Mips64el | Arch::Mips64, Os::Linux) => Abi::N64,
            (Arch::S390x, Os::Linux) => Abi::S390x,
            (Arch::Sparc64, Os::Linux) => Abi::V9,
            (Arch::I686, Os::Linux) => Abi::I386,
            (Arch::Riscv32, Os::Linux) => Abi::Ilp32d,
            (Arch::Armv7, Os::Linux) if target.softfp() => Abi::AapcsSoftfp,
            (Arch::Armv7, Os::Linux) => Abi::AapcsVfp,
            (Arch::Wasm32, Os::Linux) => Abi::Wasm,
            _ => return None,
        })
    }

    /// The conventions that give each argument a position, whatever its
    /// type: how many positions are registers.
    pub fn positions(self) -> Option<usize> {
        match self {
            Abi::Win64 => Some(4),
            Abi::Elfv2 | Abi::N64 => Some(8),
            Abi::V9 => Some(6),
            _ => None,
        }
    }

    /// Whether a float goes to an integer register when those of floats are
    /// taken.
    fn floats_overflow_to_ints(self) -> bool {
        matches!(self, Abi::Lp64d | Abi::La64)
    }

    /// Whether a variable float is passed as an integer.
    fn variable_floats_as_ints(self) -> bool {
        matches!(self, Abi::Lp64d | Abi::La64 | Abi::Elfv2 | Abi::N64 | Abi::V9 | Abi::WinA64)
    }

    /// Whether the address of a `sret` result travels in a register of its
    /// own (x8): the `sret` flag of the IR.
    pub fn sret_register(self) -> bool {
        matches!(self, Abi::Aapcs64 | Abi::Apple64 | Abi::WinA64)
    }

    /// The conventions of Windows, whose programs have `msvcrt.dll` for
    /// their only library.
    pub fn windows(self) -> bool {
        matches!(self, Abi::Win64 | Abi::WinA64)
    }

    /// Whether a function gives back the address of its `sret` result.
    pub fn returns_sret(self) -> bool {
        matches!(self, Abi::SysV | Abi::Win64 | Abi::N64 | Abi::I386)
    }

    /// The conventions of the targets of 32-bit pointers, placed by
    /// [`crate::abi32`].
    pub fn words32(self) -> bool {
        matches!(self, Abi::I386 | Abi::Ilp32d | Abi::AapcsVfp | Abi::AapcsSoftfp)
    }

    /// Whether a function with these conventions follows the base standard
    /// of ARMv7 (its floats as their bits in the integer registers): every
    /// function on Android, those with `variadic` arguments on Linux.
    pub fn arm_base(self, variadic: bool) -> bool {
        self == Abi::AapcsSoftfp || (variadic && self == Abi::AapcsVfp)
    }

    /// Whether `va_list` is a pointer that walks 8-byte words.
    pub fn va_list_is_pointer(self) -> bool {
        !matches!(self, Abi::SysV | Abi::Aapcs64 | Abi::S390x)
    }

    /// The conventions imported first, whose results keep the form they
    /// were given then: a narrow integer in its own type.
    fn narrow_results(self) -> bool {
        matches!(self, Abi::SysV | Abi::Aapcs64 | Abi::Lp64d)
    }
}

/// Registers of arguments: (integers, floats).
pub fn arg_regs(abi: Abi) -> (usize, usize) {
    match abi {
        Abi::SysV => (6, 8),
        Abi::S390x => (5, 4),
        Abi::V9 => (6, 16),
        _ => (8, 8),
    }
}

/// How an LLVM parameter (or argument) is passed.
#[derive(Clone, Debug, PartialEq)]
pub enum Pass {
    /// Each scalar of the value in a parameter of its own, in the order of
    /// [`Layout::wire`].
    Leaves(Vec<Leaf>),
    /// An integer (`signext` or `zeroext`) of `bits` bits widened to `to`.
    Widened { signed: bool, bits: u32, to: Type },
    /// `byval(T)`: the `size` bytes behind the pointer, as 8-byte words: of
    /// the stack, or (`stack` unset) placed as any other argument. `align`
    /// is that of the copy.
    ByVal { size: u64, stack: bool, align: u64 },
    /// `byval(T)` where the convention passes the address of a copy of the
    /// `size` bytes, aligned to `align`.
    Copy { size: u64, align: u64 },
    /// A variadic float passed in an integer register (RISC-V); a `half`
    /// as an `i16`.
    FloatAsInt(Type),
    /// A variadic value passed as the 8-byte words of its `size` bytes of
    /// memory; with `stack`, they must go to the stack.
    /// An `x86_fp80` of x86-64 System V is one of 16 bytes, named or not.
    Words { size: u64, stack: bool },
    /// A variadic scalar that takes 8 bytes of the stack (Apple Silicon),
    /// widened to this type; with `stack`, it must be put there here.
    Slot { ty: Type, stack: bool },
    /// An `inreg` integer of `bits` bits in the upper bits of a doubleword
    /// (big-endian MIPS).
    Upper { bits: u32 },
    /// SPARC64: an `i32` or a `float` marked `inreg` (a piece of a
    /// structure), which takes half a doubleword: see [`halves`].
    Half(Type),
    /// SPARC64: a doubleword of two halves, the first in its upper bits
    /// (`second` is `None` when it is alone there), as one value of type
    /// `image`: `F64` in a float register when the first is a `float`,
    /// `I64` otherwise.
    Pair { image: Type, first: Type, second: Option<Type> },
    /// SPARC64: the second half of a [`Pass::Pair`], which carries it.
    Joined,
    /// A value aligned on 16 bytes that the convention starts at an even
    /// place (register or word of the stack), after a word that is not
    /// used: see [`align`].
    Padded(Box<Pass>),
    /// A value that goes to the stack while registers are left (AArch64):
    /// see [`settle`].
    Stack(Box<Pass>),
    /// The targets of 32 bits: `byval(T)`, the `size` bytes behind the
    /// pointer as words of 4 bytes, aligned to `align` (see
    /// [`crate::abi32`]).
    ByVal32 { size: u64, align: u64 },
    /// The targets of 32 bits: the leaves of a value, its floats as the
    /// integers of their bits (a variable argument of RISC-V 32, any
    /// argument of a function with variable arguments of ARMv7).
    Bits(Vec<Type>),
    /// x86-64 System V: a `<2 x float>`, or a vector of 1 to 4 `half`s, in
    /// one register of SSE, as the `f64` of its bits, the first float in the
    /// low half (see [`float_pairs`]).
    FloatPair,
    /// Such a vector once the registers of SSE are taken: LLVM makes one of
    /// 16 bytes of it, which takes 16 bytes of the stack, aligned.
    PairOnStack,
    /// Windows on x86-64: a vector of SSE (see [`xmm_parts`]), its `parts`
    /// pieces of 16 bytes each in a copy aligned to 16 that the caller
    /// makes, and passed by their addresses, one position each.
    Vector { parts: u64 },
    /// x86-64 and AArch64: a vector of 16 bytes as a vector of the IR,
    /// whole in one vector register (xmm, v), on Windows on x86-64 by the
    /// address of a copy (see [`whole`]).
    Whole(Type),
    /// AArch64: a vector of 8 bytes in a `d` register, or the vectors of a
    /// homogeneous aggregate in vector registers in a row (see [`neon`]).
    Neon(Vec<Neon>),
    /// An integer too wide for the registers a convention gives one, by the
    /// address of a copy of its `size` bytes that the caller makes (see
    /// [`by_address`]).
    Indirect { size: u64 },
    /// ARMv7: an `i128` as its four words, each with a place of its own
    /// after the first (see [`crate::abi32`]).
    FourWords,
}

/// A parameter of the RYVEX signature, before placement.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Piece {
    pub ty: Type,
    /// Whether it must go to the stack (a word of a `byval` value).
    pub stack: bool,
    /// A `float` of a structure that lies in the second half of a
    /// doubleword: ELFv2 gives it a register of its own, but the doubleword
    /// of the parameters it shares with the `float` before it.
    pub joined: bool,
}

impl Piece {
    fn new(ty: Type, stack: bool) -> Piece {
        Piece { ty, stack, joined: false }
    }
}

impl Pass {
    pub fn pieces(&self) -> Vec<Piece> {
        let words = |size: u64, stack: bool| vec![Piece::new(Type::I64, stack); size.div_ceil(8) as usize];
        match self {
            Pass::Leaves(l) => l
                .iter()
                .map(|l| Piece { ty: l.ty, stack: false, joined: l.ty == Type::F32 && l.offset % 8 == 4 })
                .collect(),
            Pass::Widened { to, .. } => vec![Piece::new(*to, false)],
            Pass::ByVal { size, stack, .. } | Pass::Words { size, stack } => words(*size, *stack),
            Pass::Copy { .. } => vec![Piece::new(Type::Ptr, false)],
            Pass::FloatAsInt(_) | Pass::Upper { .. } | Pass::Half(_) => vec![Piece::new(Type::I64, false)],
            Pass::Pair { image, .. } => vec![Piece::new(*image, false)],
            Pass::Joined => vec![],
            Pass::Slot { ty, stack } => vec![Piece::new(*ty, *stack)],
            // The word before the value goes where the value goes.
            Pass::Padded(inner) => {
                let inner = inner.pieces();
                let mut pieces = vec![Piece::new(Type::I64, inner.first().is_some_and(|p| p.stack))];
                pieces.extend(inner);
                pieces
            }
            Pass::Stack(inner) => inner.pieces().into_iter().map(|p| Piece { stack: true, ..p }).collect(),
            Pass::ByVal32 { size, .. } => vec![Piece::new(Type::I32, false); size.div_ceil(4) as usize],
            Pass::Bits(types) => types.iter().map(|&t| Piece::new(bits_of(t), false)).collect(),
            Pass::FloatPair => vec![Piece::new(Type::F64, false)],
            Pass::PairOnStack => vec![Piece::new(Type::Vector(Lane::F64), false)],
            Pass::Vector { parts } => vec![Piece::new(Type::Ptr, false); *parts as usize],
            Pass::Whole(t) => vec![Piece::new(*t, false)],
            Pass::Neon(members) => members.iter().map(|m| Piece::new(m.ty(), false)).collect(),
            Pass::Indirect { .. } => vec![Piece::new(Type::Ptr, false)],
            Pass::FourWords => vec![Piece::new(Type::I32, false); 4],
        }
    }
}

/// The values LLVM divides an argument or a parameter of type `ty` into, in
/// the order of their leaves: each is passed as an argument of its own type
/// would be, with the attributes of the whole. Rust's own convention writes
/// such aggregates (a pair of two scalars), and so do the front-ends that
/// have another one than that of C.
///
/// Only a type that LLVM keeps together, in registers in a row or whole on
/// the stack, is one value here, and a type that is not an aggregate:
///
/// - on AArch64 and PowerPC64, an array, not a structure; on AArch64 one of
///   words, of floats of one type or of vectors, since one of smaller
///   integers has no registers of its size and is divided;
/// - on ARMv7, for a function whose floats are in float registers, an array
///   of integers and a homogeneous aggregate of floats (`base`: the function
///   follows the base standard).
pub fn parts(lay: &Layout, ty: &Ty, base: bool) -> Result<Vec<Ty>, Error> {
    let mut out = vec![];
    if kept_together(lay, ty, base)? {
        out.push(ty.clone());
        return Ok(out);
    }
    match lay.resolve(ty)? {
        Ty::Struct(fields, _) => {
            for f in fields {
                add_values(lay, f, &mut out)?;
            }
        }
        Ty::Array(n, e) => {
            for _ in 0..*n {
                add_values(lay, e, &mut out)?;
            }
        }
        _ => out.push(ty.clone()),
    }
    Ok(out)
}

/// The scalars and the vectors of a value, in order.
fn add_values(lay: &Layout, ty: &Ty, out: &mut Vec<Ty>) -> Result<(), Error> {
    if out.len() > crate::layout::MAX_LEAVES {
        return Err(Error::new(0, "an argument of too many scalars"));
    }
    match lay.resolve(ty)? {
        Ty::Struct(fields, _) => fields.iter().try_for_each(|f| add_values(lay, f, out)),
        Ty::Array(n, e) => (0..*n).try_for_each(|_| add_values(lay, e, out)),
        t => {
            // An integer of several words alone and one of an aggregate have
            // other places on some targets, so the second stays in an
            // aggregate here. LLVM aligns an `i128` alone on 16 bytes of the
            // stack on i686 and x86-64, where it does not divide it between
            // a register and the stack. Where one alone goes by its address,
            // LLVM as a caller and LLVM as a callee do not agree on one of
            // an aggregate, which `unlike_llvm` refuses; nor do they with and
            // without optimization, on Apple Silicon, on the bytes of the
            // stack that a narrow one of an aggregate takes.
            let inside = match lay.abi {
                Abi::I386 | Abi::SysV => *t == Ty::Int(128),
                Abi::Apple64 => matches!(t, Ty::Int(..32)),
                _ => by_address(lay, t).is_some(),
            };
            out.push(if inside { Ty::Struct(vec![t.clone()], false) } else { t.clone() });
            Ok(())
        }
    }
}

/// Whether LLVM keeps the values of an aggregate together: see [`parts`].
fn kept_together(lay: &Layout, ty: &Ty, base: bool) -> Result<bool, Error> {
    let resolved = lay.resolve(ty)?;
    let array = matches!(resolved, Ty::Array(..));
    if !array && !matches!(resolved, Ty::Struct(..)) {
        return Ok(true);
    }
    match lay.abi {
        Abi::Elfv2 => Ok(array),
        Abi::Aapcs64 | Abi::Apple64 | Abi::WinA64 if array => {
            let mut all = vec![];
            add_values(lay, ty, &mut all)?;
            // A `ptr` is a word like another.
            let kind = |t: &Ty| match t {
                Ty::Ptr => Ty::Int(64),
                Ty::Struct(one, _) => one[0].clone(),
                t => t.clone(),
            };
            let Some(first) = all.first().map(kind) else { return Ok(false) };
            Ok(!matches!(first, Ty::Int(b) if b < 64) && all.iter().all(|t| kind(t) == first))
        }
        Abi::AapcsVfp if !base => {
            if let Ty::Array(_, e) = resolved
                && matches!(lay.resolve(e)?, Ty::Int(_))
            {
                return Ok(true);
            }
            let leaves = lay.crossing(ty)?;
            let first = leaves.first().map(|l| l.ty);
            Ok(leaves.len() <= 4 && first.is_some_and(Type::is_float) && leaves.iter().all(|l| Some(l.ty) == first))
        }
        _ => Ok(false),
    }
}

/// The bytes of an integer that LLVM passes by the address of a copy: one of
/// more than two registers on RISC-V and LoongArch, an `i128` on s390x.
/// Those whose bits do not fill their words are refused by [`unlike_llvm`],
/// and so are the wider ones of s390x, whose copy has another size on the
/// processors with registers of vectors.
pub fn by_address(lay: &Layout, ty: &Ty) -> Option<u64> {
    let Ok(Ty::Int(bits)) = lay.resolve(ty) else { return None };
    let wide = match lay.abi {
        Abi::Lp64d | Abi::La64 => *bits > 128,
        Abi::Ilp32d => *bits > 64,
        Abi::S390x => *bits == 128,
        _ => false,
    };
    (wide && bits.is_multiple_of(64)).then(|| u64::from(bits / 8))
}

/// x86-64 System V: the `<2 x float>` in a value of type `ty`, the offset
/// and the number of floats of each. The backend of LLVM passes and returns such a vector in one
/// register of SSE, its first float in the low half, and that is how clang
/// writes an eightbyte of a structure that holds two floats: `<2 x float>`
/// alone, `{ <2 x float>, double }`, `{ double, <2 x float> }`,
/// `{ <2 x float>, <2 x float> }`, `{ <2 x float>, float }`... So are its
/// eightbytes of floats of 16 bits: `<2 x half>`, `<4 x half>` (with a
/// `float` in them too), of which LLVM makes a vector of 8 `half`s in the
/// same register. A vector of integers of 8 bytes or less
/// ([`small_integers`]) is in the low bytes of such a register too: rustc
/// passes a `u8x8` so. Empty for the other conventions, where the elements
/// cross one by one.
pub fn float_pairs(lay: &Layout, ty: &Ty) -> Result<Vec<(u64, usize)>, Error> {
    let mut out = vec![];
    if lay.abi == Abi::SysV {
        add_float_pairs(lay, ty, 0, &mut out)?;
    }
    Ok(out)
}

fn add_float_pairs(lay: &Layout, ty: &Ty, base: u64, out: &mut Vec<(u64, usize)>) -> Result<(), Error> {
    match lay.resolve(ty)? {
        Ty::Vector(2, e) if *lay.resolve(e)? == Ty::Float => out.push((base, 2)),
        Ty::Vector(n @ 1..=4, e) if *lay.resolve(e)? == Ty::Half => out.push((base, *n as usize)),
        Ty::Vector(n, _) if small_integers(lay, ty)? => out.push((base, *n as usize)),
        Ty::Struct(fields, packed) => {
            let (offsets, _) = lay.offsets(fields, *packed)?;
            for (f, o) in fields.iter().zip(offsets) {
                add_float_pairs(lay, f, base + o, out)?;
            }
        }
        Ty::Array(n, e) => {
            let size = lay.size(e)?;
            for i in 0..*n {
                add_float_pairs(lay, e, base + i * size, out)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Whether a type is a vector of integers that fill 8 bytes or less, as many
/// as a power of two: LLVM adds elements to fill a register of SSE. (One of
/// one element is that element.)
fn small_integers(lay: &Layout, ty: &Ty) -> Result<bool, Error> {
    let Ty::Vector(n, e) = lay.resolve(ty)? else { return Ok(false) };
    let Ty::Int(bits @ (8 | 16 | 32)) = lay.resolve(e)? else { return Ok(false) };
    Ok(*n > 1 && n.is_power_of_two() && *n * u64::from(*bits) <= 64)
}

/// The values a result of type `ty` crosses a call as, on x86-64 System
/// V: for each, the indices of the leaves it holds, one, or the floats of a
/// vector of [`float_pairs`], and its type, `f64` for such a vector.
pub fn sse_values(lay: &Layout, ty: &Ty) -> Result<Vec<(Vec<usize>, Type)>, Error> {
    let pairs = float_pairs(lay, ty)?;
    let leaves = lay.crossing(ty)?;
    let mut out = vec![];
    let mut i = 0;
    while i < leaves.len() {
        match pairs.iter().find(|p| p.0 == leaves[i].offset) {
            Some(&(_, n)) => {
                out.push(((i..i + n).collect(), Type::F64));
                i += n;
            }
            None => {
                out.push((vec![i], leaves[i].ty));
                i += 1;
            }
        }
    }
    Ok(out)
}

/// A vector of `half`s as the integers of their bits, the form its elements
/// have here: it crosses a call as a vector of `i16` does.
fn halves_as_integers(lay: &Layout, ty: &Ty) -> Option<Ty> {
    match lay.resolve(ty) {
        Ok(Ty::Vector(n, e)) if matches!(lay.resolve(e), Ok(Ty::Half)) => Some(Ty::Vector(*n, Box::new(Ty::Int(16)))),
        _ => None,
    }
}

/// A vector type of LLVM of integers of 8 to 64 bits or of floats: the
/// vector of the IR of its elements, and their number.
pub(crate) fn vector_type(lay: &Layout, ty: &Ty) -> Option<(Type, usize)> {
    let Ok(Ty::Vector(n, e)) = lay.resolve(ty) else { return None };
    let lane = match lay.resolve(e).ok()? {
        Ty::Int(8) => Lane::I8,
        Ty::Int(16) => Lane::I16,
        Ty::Int(32) => Lane::I32,
        Ty::Int(64) => Lane::I64,
        Ty::Float => Lane::F32,
        Ty::Double => Lane::F64,
        _ => return None,
    };
    Some((Type::Vector(lane), *n as usize))
}

/// The vector of the IR of a vector type of LLVM of 16 bytes, of integers
/// of 8 to 64 bits or of floats: `<4 x float>`, `<16 x i8>`...
pub fn vector16(lay: &Layout, ty: &Ty) -> Option<Type> {
    vector_type(lay, ty).and_then(|(vt, n)| (vt.lane()?.count() as usize == n).then_some(vt))
}

/// Whether vectors of 32 bytes are held in one of the IR ([`vector32`]).
pub(crate) fn has_vector32(lay: &Layout) -> bool {
    lay.abi == Abi::SysV
}

/// The vector of the IR of a vector type of LLVM of 32 bytes on x86-64
/// (System V): `<8 x float>`, `<32 x i8>`... (computed in ymm registers with
/// AVX, by halves without).
pub fn vector32(lay: &Layout, ty: &Ty) -> Option<Type> {
    if !has_vector32(lay) {
        return None;
    }
    vector_type(lay, ty).and_then(|(vt, n)| (2 * vt.lane()?.count() as usize == n).then(|| vt.wide()))
}

/// A vector type of LLVM of 8 bytes of such elements (`<2 x float>`, `<8 x
/// i8>`, `<1 x i64>`...): the vector of the IR whose low half holds it, and
/// the number of its elements.
fn vector8(lay: &Layout, ty: &Ty) -> Option<(Type, usize)> {
    vector_type(lay, ty).filter(|&(vt, n)| vt.lane().is_some_and(|l| l.count() as usize == 2 * n))
}

/// The vector of the IR that holds the elements of a vector type of LLVM,
/// and their number: a vector of 16 bytes fills it ([`vector16`]), one
/// of 32 on x86-64 too ([`vector32`]); on
/// AArch64 one of 8 bytes of two elements or more fills its low half, a
/// `d` register, as NEON computes it, the lanes above holding anything.
pub fn vector_lanes(lay: &Layout, ty: &Ty) -> Option<(Type, usize)> {
    if let Some(vt) = vector16(lay, ty).or_else(|| vector32(lay, ty)) {
        return Some((vt, vt.lanes() as usize));
    }
    (lay.arch == Arch::Aarch64).then(|| vector8(lay, ty)).flatten().filter(|&(_, n)| n > 1)
}

/// AArch64: a vector that crosses a call in a vector register, alone or as
/// a member of a homogeneous aggregate ([`neon`]): the vector of the IR its
/// elements are put in, their number, and whether it has 8 bytes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Neon {
    pub vt: Type,
    pub n: usize,
    pub short: bool,
}

impl Neon {
    /// The type of the register: for 8 bytes, a `d` register, the low
    /// half of a vector register, as the `f64` of its bits; for 16, the
    /// vector itself.
    pub fn ty(self) -> Type {
        if self.short { Type::F64 } else { self.vt }
    }
}

/// AArch64 (AAPCS64, and macOS and Windows on it): the vectors of a value
/// that the convention places as short vectors, each in a vector register,
/// from v0 for a result:
///
/// - a vector of 8 bytes alone (`<2 x float>`, `<4 x i16>`, `<1 x i64>`...),
///   in the low half of its register, a `d` register;
/// - a homogeneous aggregate of vectors, an array or a structure of one to
///   four vectors of one size, 8 or 16 bytes, whatever their elements
///   (clang passes one as an array of the type of the first, `[2 x <2 x
///   float>]`, and returns it as the structure itself), in as many
///   registers in a row; else it is whole on the stack, aligned as it is
///   in memory, and no later argument takes a vector register.
///
/// `None` for any other type, and for a vector of 16 bytes alone, passed
/// [`whole`].
pub fn neon(lay: &Layout, ty: &Ty) -> Option<Vec<Neon>> {
    fn members(lay: &Layout, ty: &Ty, out: &mut Vec<Neon>) -> Option<()> {
        match lay.resolve(ty).ok()? {
            Ty::Vector(..) => {
                let integers = halves_as_integers(lay, ty);
                let ty = integers.as_ref().unwrap_or(ty);
                let member = match vector16(lay, ty) {
                    Some(vt) => Neon { vt, n: vt.lane()?.count() as usize, short: false },
                    None => vector8(lay, ty).map(|(vt, n)| Neon { vt, n, short: true })?,
                };
                out.push(member);
            }
            Ty::Array(n, e) if *n <= 4 => {
                for _ in 0..*n {
                    members(lay, e, out)?;
                }
            }
            Ty::Struct(fields, false) => {
                for f in fields {
                    members(lay, f, out)?;
                }
            }
            _ => return None,
        }
        (out.len() <= 4).then_some(())
    }
    if !matches!(lay.abi, Abi::Aapcs64 | Abi::Apple64 | Abi::WinA64) {
        return None;
    }
    let mut out = vec![];
    members(lay, ty, &mut out)?;
    let first = *out.first()?;
    if out.iter().any(|m| m.short != first.short)
        || (out.len() == 1 && !first.short && matches!(lay.resolve(ty), Ok(Ty::Vector(..))))
    {
        return None;
    }
    Some(out)
}

/// The vector of the IR that a value of type `ty` crosses a call as, if it
/// does: a vector of 16 bytes ([`vector16`]) on x86-64 and on AArch64,
/// whose backends take such a vector whole, in one register of SSE or of
/// NEON, or on the stack aligned to 16, as the C conventions pass `__m128`
/// or `int32x4_t`; on Windows on x86-64 by the address of a copy aligned
/// to 16, and returned in xmm0. On x86-64 (System V), a vector of 32 bytes
/// ([`vector32`]) in a ymm register, for a module built for AVX ([`crate::cpu_features`]),
/// as LLVM passes it to a function that has AVX.
pub fn whole(lay: &Layout, ty: &Ty) -> Option<Type> {
    if !matches!(lay.abi, Abi::SysV | Abi::Win64 | Abi::Aapcs64 | Abi::Apple64 | Abi::WinA64) {
        return None;
    }
    let integers = halves_as_integers(lay, ty);
    let ty = integers.as_ref().unwrap_or(ty);
    let ymm = ryvex_codegen::cpu::current().has(ryvex_codegen::cpu::Features::AVX);
    vector16(lay, ty).or_else(|| ymm.then(|| vector32(lay, ty)).flatten())
}

/// Whether a piece takes a register of floats: a float, or a vector.
fn in_float_reg(t: Type) -> bool {
    t.is_float() || t.is_vector()
}

/// The integer that holds the bits of a float; any other type itself.
pub fn bits_of(t: Type) -> Type {
    match t {
        Type::F32 => Type::I32,
        Type::F64 => Type::I64,
        t => t,
    }
}

/// The type an integer of `bits` bits with these attributes is widened to
/// when it crosses a call, if it is.
pub(crate) fn widened(abi: Abi, bits: u32, attrs: &ParamAttrs) -> Option<Type> {
    if !attrs.signext && !attrs.zeroext {
        return None;
    }
    match bits {
        0..=31 => Some(Type::I32),
        // The backends keep an `i32` sign-extended in its register: an
        // unsigned one fills it where the callee may count on its zeros.
        32 if attrs.zeroext && matches!(abi, Abi::Elfv2 | Abi::S390x | Abi::V9) => Some(Type::I64),
        _ => None,
    }
}

/// How a parameter or an argument of type `ty` is passed. `variadic` is
/// `None` for a named one; for a variable argument, whether the backend is
/// told so (see [`Pass::Slot`]). On Windows on ARM64 every argument of a
/// function with variable arguments is passed as a variable one.
pub fn pass(lay: &Layout, ty: &Ty, attrs: &ParamAttrs, variadic: Option<bool>) -> Result<Pass, Error> {
    if let Some(a) = &attrs.unsupported {
        return Err(Error::new(0, format!("parameters `{a}` are not supported")));
    }
    let abi = lay.abi;
    if abi.words32() {
        return crate::abi32::pass(lay, ty, attrs, variadic.is_some(), false);
    }
    if let Some(t) = &attrs.byval {
        let size = lay.size(t)?;
        // What the attribute says, which may be less than the type asks.
        let align = if attrs.align != 0 { attrs.align } else { lay.align(t)? };
        return Ok(match abi {
            Abi::SysV | Abi::Aapcs64 | Abi::Apple64 | Abi::WinA64 | Abi::Lp64d => {
                Pass::ByVal { size, stack: true, align }
            }
            Abi::Elfv2 | Abi::N64 => Pass::ByVal { size, stack: false, align },
            Abi::Win64 | Abi::La64 | Abi::S390x | Abi::V9 | Abi::Wasm => Pass::Copy { size, align: lay.align(t)? },
            Abi::I386 | Abi::Ilp32d | Abi::AapcsVfp | Abi::AapcsSoftfp => unreachable!("see abi32"),
        });
    }
    let ty = lay.resolve(ty)?;
    if *ty == Ty::X86Fp80 && abi == Abi::SysV {
        // Refused where nothing computes it.
        lay.leaves(ty)?;
        return Ok(Pass::Words { size: 16, stack: true });
    }
    // A variable one is passed as a named one on x86-64 (Windows: by the
    // address of a copy, which its backend makes) and on AArch64 Linux.
    let vector = match variadic {
        None => whole(lay, ty),
        Some(_) if matches!(abi, Abi::SysV | Abi::Win64 | Abi::Aapcs64) => whole(lay, ty).filter(|t| t.bytes() == 16),
        Some(_) => None,
    };
    if let Some(t) = vector {
        return Ok(Pass::Whole(t));
    }
    if variadic.is_some() && abi == Abi::SysV && whole(lay, ty).is_some() {
        return Err(Error::new(0, "a vector of 32 bytes as a variable argument is not supported (x86-64)"));
    }
    if let Some(parts) = xmm_parts(lay, ty)? {
        return Ok(Pass::Vector { parts });
    }
    // A variable argument of Linux is placed as a named one.
    if let Some(members) = neon(lay, ty)
        && (variadic.is_none() || abi == Abi::Aapcs64 && members.iter().all(|m| m.short))
    {
        return Ok(Pass::Neon(members));
    }
    if abi == Abi::V9 && attrs.inreg && matches!(ty, Ty::Int(32) | Ty::Float) {
        return Ok(Pass::Half(if *ty == Ty::Float { Type::F32 } else { Type::I32 }));
    }
    if let Ty::Int(b) = ty {
        if attrs.inreg && *b < 64 && abi == Abi::N64 && lay.order == ByteOrder::Big {
            return Ok(Pass::Upper { bits: *b });
        }
        if let Some(to) = widened(abi, *b, attrs) {
            return Ok(Pass::Widened { signed: attrs.signext, bits: *b, to });
        }
        if let Some(size) = by_address(lay, ty) {
            return Ok(Pass::Indirect { size });
        }
    }
    if !float_pairs(lay, ty)?.is_empty() {
        if matches!(ty, Ty::Vector(..)) {
            return Ok(Pass::FloatPair);
        }
        if split_vectors(lay, ty, false)? {
            // Never with a function of another module.
            return Ok(Pass::Leaves(lay.crossing(ty)?));
        }
        return Err(Error::new(
            0,
            format!("an argument of type {} (an aggregate with a <2 x float> in it) is not supported", show(ty)),
        ));
    }
    let leaves = lay.crossing(ty)?;
    if let Some(told) = variadic {
        let floats = leaves.iter().any(|l| l.ty.is_float());
        if abi == Abi::Apple64 {
            // clang makes a `double` of one.
            if leaves.iter().any(is_half_float) {
                return Err(Error::new(0, "a half as a variable argument is not supported (Apple Silicon)"));
            }
            let stack = !told;
            return Ok(match leaves.as_slice() {
                [l] if l.ty.is_float() => Pass::Slot { ty: Type::F64, stack },
                [l] if l.ty == Type::Ptr => Pass::Slot { ty: Type::Ptr, stack },
                [_] => Pass::Slot { ty: Type::I64, stack },
                _ => Pass::Words { size: lay.size(ty)?, stack },
            });
        }
        if abi.variable_floats_as_ints() && floats {
            return Ok(match leaves.as_slice() {
                [l] => Pass::FloatAsInt(if is_half_float(l) { Type::I16 } else { l.ty }),
                // The RISC-V front-ends never write such an argument.
                _ if abi == Abi::Lp64d => Pass::Leaves(leaves),
                // LLVM passes a vector of floats in a float register, which
                // no argument of such a call takes; clang gives a structure
                // of floats as integers.
                _ if abi == Abi::WinA64 => {
                    return Err(Error::new(
                        0,
                        format!(
                            "an argument of type {} of a function with variable arguments (Windows on ARM64) \
                             is not supported: clang passes structures of floats as integers",
                            show(ty)
                        ),
                    ));
                }
                _ => Pass::Words { size: lay.size(ty)?, stack: false },
            });
        }
    }
    let wire = lay.wire(&leaves);
    Ok(Pass::Leaves(wire.into_iter().map(|i| leaves[i]).collect()))
}

/// Pairs the halves of doublewords on SPARC64 ([`Pass::Half`]): LLVM gives
/// each the next 4 bytes of the parameters, and any other value the next
/// doubleword, so two halves in a row share one. The front-end writes them
/// for the 32-bit pieces of a structure, which it pads to a doubleword:
/// a `float`, or the `i32` of the integers and padding after one.
///
/// Two `float`s are in the float register of their place, two `i32`s in
/// its integer register. A `float` and an `i32` in one doubleword are
/// refused, in either order: LLVM puts each in a register of its kind,
/// which a RYVEX parameter is not, and the `i32` may be an `int` of the
/// structure as well as the padding after a last `float` (`struct { float
/// f; int i; }` and `struct { float f; }` come as the same `float inreg,
/// i32 inreg`). The variable ones (the first not of the `named`) are
/// integers, as variable floats are, and both halves travel together.
pub fn halves(passes: &mut [Pass], named: usize) -> Result<(), Error> {
    let mut i = 0;
    while i < passes.len() {
        let Pass::Half(first) = passes[i] else {
            i += 1;
            continue;
        };
        let second = match passes.get(i + 1) {
            Some(Pass::Half(t)) => Some(*t),
            _ => None,
        };
        let variable = i >= named;
        if !variable && second.is_some_and(|t| t != first) {
            return Err(mixed_doubleword("an argument"));
        }
        let image = if first == Type::F32 && !variable { Type::F64 } else { Type::I64 };
        passes[i] = Pass::Pair { image, first, second };
        if second.is_some() {
            passes[i + 1] = Pass::Joined;
        }
        i += 1 + second.is_some() as usize;
    }
    Ok(())
}

/// Gives the arguments of a call, or the parameters of a function, the form
/// that depends on where each lands on AArch64. `types` are their LLVM
/// types. With `sret`, the first is the address of the result, in x8.
///
/// - A value clang passes as an array (a structure of two doublewords, or
///   of floats of one type) is in consecutive registers or whole on the
///   stack, and once one went to the stack no later value takes a register
///   of its kind. On Linux its floats lie on the stack as in memory.
/// - An `i128` is whole in registers, or on the stack at a multiple of 16
///   bytes, and then x7 is not used. On Linux it starts at an even
///   register, after one that is not used; on macOS at any.
/// - On Apple Silicon an argument on the stack takes the size of its type:
///   a `char` or a `short` that finds no register left travels in its own
///   type, not widened to an `int`.
///
/// - On Apple Silicon a variable argument aligned on 16 bytes (an `i128`)
///   starts at a multiple of 16 of the stack, after a word that is not used.
pub fn settle(lay: &Layout, types: &[&Ty], passes: &mut [Pass], sret: bool) -> Result<Settled, Error> {
    let apple = match lay.abi {
        Abi::Aapcs64 | Abi::WinA64 => false,
        Abi::Apple64 => true,
        _ => return Ok(Settled::default()),
    };
    // The registers taken, of integers and of floats; whether those left
    // are closed to the values that follow; the bytes of the stack taken.
    let (mut taken, mut closed, mut stack) = ([0usize; 2], [false; 2], 0u64);
    let on_stack = |stack: &mut u64, pieces: &[Piece]| {
        for p in pieces {
            let size = if apple || p.ty.is_vector() { p.ty.bytes() as u64 } else { 8 };
            *stack = stack.next_multiple_of(size) + size;
        }
    };
    for (i, (ty, pass)) in types.iter().zip(passes.iter_mut()).enumerate() {
        if sret && i == 0 {
            continue;
        }
        let pieces = pass.pieces();
        // Windows: a float among the arguments of a function with variable
        // arguments, which takes an integer register as an integer does.
        let int = matches!(pass, Pass::FloatAsInt(_));
        if !matches!(pass, Pass::Leaves(_) | Pass::Widened { .. } | Pass::Whole(_) | Pass::Neon(_)) && !int {
            // Bytes or variable arguments that go to the stack.
            stack = stack.next_multiple_of(8);
            if apple && matches!(pass, Pass::Words { .. }) && lay.align(ty)? == 16 && stack % 16 == 8 {
                *pass = Pass::Padded(Box::new(pass.clone()));
                stack += 8;
            }
            stack += 8 * pieces.len() as u64;
            continue;
        }
        let ty = lay.resolve(ty)?;
        let kind = pieces.first().is_some_and(|p| in_float_reg(p.ty)) as usize;
        let free = if closed[kind] { 0 } else { 8 - taken[kind] };
        if matches!(ty, Ty::Int(65..=128)) {
            let odd = !apple && taken[0] % 2 == 1;
            if free >= 2 + odd as usize {
                if odd {
                    *pass = Pass::Padded(Box::new(pass.clone()));
                }
                taken[0] += 2 + odd as usize;
                continue;
            }
            if stack.next_multiple_of(8) % 16 == 8 {
                *pass = Pass::Padded(Box::new(pass.clone()));
            }
            if taken[0] < 8 {
                *pass = Pass::Stack(Box::new(pass.clone()));
            }
            closed[0] = true;
            on_stack(&mut stack, &pass.pieces());
            continue;
        }
        // A homogeneous aggregate of vectors is one too, whatever its type.
        let array = matches!(ty, Ty::Array(..)) || matches!(pass, Pass::Neon(m) if m.len() > 1);
        if array && pieces.iter().all(|p| in_float_reg(p.ty) == (kind == 1)) {
            if pieces.len() <= free {
                taken[kind] += pieces.len();
                continue;
            }
            if !apple && pieces.len() > 1 && pieces[0].ty == Type::F32 {
                *pass = Pass::Words { size: lay.size(ty)?, stack: true };
            } else if taken[kind] < 8 {
                *pass = Pass::Stack(Box::new(pass.clone()));
            }
            closed[kind] = true;
            on_stack(&mut stack, &pass.pieces());
            continue;
        }
        // Scalars, each where its kind has a place.
        let mut forced = false;
        let mut landed = vec![];
        for p in &pieces {
            let kind = in_float_reg(p.ty) as usize;
            if taken[kind] < 8 && !closed[kind] {
                taken[kind] += 1;
            } else {
                forced |= taken[kind] < 8;
                landed.push(*p);
            }
        }
        if !landed.is_empty() && apple && matches!(pass, Pass::Leaves(l) if l.iter().any(is_half_float)) {
            return Err(Error::new(0, "a half on the stack as an argument is not supported (Apple Silicon)"));
        }
        if !landed.is_empty()
            && apple
            && let Pass::Widened { bits, to: Type::I32, .. } = *pass
        {
            *pass = Pass::Leaves(vec![Leaf { ty: container(bits), bits, offset: 0 }]);
            landed = pass.pieces();
        }
        if forced {
            *pass = Pass::Stack(Box::new(pass.clone()));
        }
        on_stack(&mut stack, &landed);
    }
    Ok(Settled { closed })
}

/// What [`settle`] tells of the arguments of AArch64.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Settled {
    /// Whether the registers left were closed, those of integers and those
    /// of floats: the variable arguments do not come in them then.
    pub closed: [bool; 2],
}

/// x86-64 System V: puts whole on the stack the `i128` that finds less than
/// two integer registers left, which later integers may still take, and
/// aligns there the `i128` and the structures in memory (`byval`), with
/// words before them, as an `x86_fp80`. A structure aligned to more than 16 bytes is at the
/// offset the convention gives it; its address is then so aligned if the
/// caller aligned its arguments, which RYVEX does not: `caller` refuses it.
pub fn settle_sysv(lay: &Layout, types: &[&Ty], passes: &mut [Pass], caller: bool) -> Result<(), Error> {
    if lay.abi != Abi::SysV {
        return Ok(());
    }
    // The registers taken, and the bytes of the stack.
    let (mut ints, mut floats, mut stack) = (0, 0, 0u64);
    for (ty, pass) in types.iter().zip(passes) {
        let mut align = 8;
        match pass {
            Pass::ByVal { align: wanted, .. } => {
                if *wanted > 16 && caller {
                    let what = "a structure aligned to more than 16 bytes passed by value";
                    return Err(Error::new(0, format!("{what} to a function of another module (x86-64)")));
                }
                align = (*wanted).max(8);
            }
            Pass::Leaves(l) if l.len() == 2 && *lay.resolve(ty)? == Ty::Int(128) && ints + 2 > 6 => {
                *pass = Pass::Stack(Box::new(pass.clone()));
                align = 16;
            }
            Pass::Words { .. } if *lay.resolve(ty)? == Ty::X86Fp80 => align = 16,
            // Placed below, as the vector of 16 bytes it becomes.
            Pass::FloatPair if floats == 8 => *pass = Pass::PairOnStack,
            _ => {}
        }
        let to = stack.next_multiple_of(align);
        while stack < to {
            *pass = Pass::Padded(Box::new(pass.clone()));
            stack += 8;
        }
        // The words before are in the pieces, and counted here.
        stack -= 8 * padding(pass);
        for p in pass.pieces() {
            let taken = if in_float_reg(p.ty) { (&mut floats, 8) } else { (&mut ints, 6) };
            if !p.stack && *taken.0 < taken.1 {
                *taken.0 += 1;
            } else {
                let size = if p.ty.is_vector() { u64::from(p.ty.bytes()) } else { 8 };
                stack = stack.next_multiple_of(size) + size;
            }
        }
    }
    Ok(())
}

/// The words before a value.
fn padding(pass: &Pass) -> u64 {
    match pass {
        Pass::Padded(inner) => 1 + padding(inner),
        _ => 0,
    }
}

/// Whether a value has a vector that LLVM passes in vector registers, or
/// by its address, and RYVEX by its elements: with a function of another
/// module they would not meet. Those they pass alike are [`whole`], those of
/// [`neon`] and of [`xmm_parts`], on x86-64 a vector of one element, which is
/// that element, and on System V the small ones ([`float_pairs`]) and as a
/// `result` one of 32 bytes ([`RetForm::Halves`]).
///
/// What LLVM does with another goes by the target and the extensions of the
/// function: AArch64 widens the elements of the `<4 x i8>` that clang writes
/// as a result, s390x and LoongArch have registers of vectors, RISC-V and
/// SPARC64 pass some by their address.
pub fn split_vectors(lay: &Layout, ty: &Ty, result: bool) -> Result<bool, Error> {
    // WebAssembly without `simd128`: each element is a parameter (a function
    // with it is refused before).
    if lay.abi == Abi::Wasm {
        return Ok(false);
    }
    if whole(lay, ty).is_some() || neon(lay, ty).is_some() || result && vector32(lay, ty).is_some() {
        return Ok(false);
    }
    let ty = lay.resolve(ty)?;
    if xmm_parts(lay, ty)?.is_some() || result && low_xmm(lay, ty)? {
        return Ok(false);
    }
    // An argument that is an aggregate with a small vector is taken apart.
    has_vector(lay, ty, result || matches!(ty, Ty::Vector(..)))
}

/// Whether a result is in the low half of xmm0 on i686: a vector of 4 or 8
/// bytes, as which rustc returns an `f32` or an `f64` of its own convention.
pub fn low_xmm(lay: &Layout, ty: &Ty) -> Result<bool, Error> {
    Ok(match lay.resolve(ty)? {
        Ty::Vector(4 | 8, e) if lay.abi == Abi::I386 => *lay.resolve(e)? == Ty::Int(8),
        _ => false,
    })
}

/// Whether a type is or has a vector; on x86-64 not one of one element, nor
/// on System V a small one where they are passed as such (`small`).
fn has_vector(lay: &Layout, ty: &Ty, small: bool) -> Result<bool, Error> {
    Ok(match lay.resolve(ty)? {
        Ty::Vector(n, _) if lay.arch == Arch::X86_64 => *n > 1 && !(small && !float_pairs(lay, ty)?.is_empty()),
        Ty::Vector(..) => true,
        Ty::Array(_, e) => has_vector(lay, e, small)?,
        Ty::Struct(fields, _) => {
            for f in fields {
                if has_vector(lay, f, small)? {
                    return Ok(true);
                }
            }
            false
        }
        _ => false,
    })
}

/// A scalar of a value as LLVM counts them: an integer whole whatever its
/// width, a pointer as one.
struct Scalar {
    float: bool,
    bits: u64,
}

/// The scalars of a value, in order; those of a vector are its elements.
fn add_scalars(lay: &Layout, ty: &Ty, out: &mut Vec<Scalar>) -> Result<(), Error> {
    if out.len() > crate::layout::MAX_LEAVES {
        return Err(Error::new(0, "a value of too many scalars"));
    }
    let mut one = |float, bits| out.push(Scalar { float, bits });
    match lay.resolve(ty)? {
        Ty::Int(b) => one(false, u64::from(*b)),
        Ty::Ptr => one(false, 8 * lay.ptr_bytes),
        Ty::Half | Ty::BFloat => one(true, 16),
        Ty::Float => one(true, 32),
        Ty::Double => one(true, 64),
        Ty::X86Fp80 => one(true, 80),
        Ty::Array(n, e) | Ty::Vector(n, e) => {
            for _ in 0..*n {
                add_scalars(lay, e, out)?;
            }
        }
        Ty::Struct(fields, _) => {
            for f in fields {
                add_scalars(lay, f, out)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Whether LLVM returns a value of a type through memory: it has more parts
/// than the registers the convention gives to results. The caller gives the
/// address where they go before the other arguments, as that of a `sret`
/// result, and each scalar is there at its offset in the type.
///
/// What a result has, for each convention, integers and floats: three and
/// four on x86-64 (the last two floats in st0 and st1), three words and two
/// floats on i686, eight and eight on AArch64, two of any kind on RISC-V and
/// LoongArch, two of 64 bits or four narrower ones and two floats on MIPS64,
/// four and eight on PowerPC64, four and four on s390x, where any `i128` is
/// in memory, the first six positions for integers and sixteen for floats on
/// SPARC64, four words and the sixteen `s` registers on ARMv7, or four words
/// in all in a function that follows the base standard (`base`).
///
/// No front-end returns so what the convention of C has in a structure,
/// which is a `sret` parameter in the IR: these are the results of Rust's own
/// convention and of the languages that write several results as an
/// aggregate.
pub fn through_memory(lay: &Layout, ty: &Ty, base: bool) -> Result<bool, Error> {
    // Those with a vector are for `split_vectors` to say.
    if *ty != Ty::Void && lay.abi == Abi::Wasm {
        return Ok(lay.crossing(ty)?.len() > 1);
    }
    if *ty == Ty::Void || has_vector(lay, ty, false)? {
        return Ok(false);
    }
    let mut all = vec![];
    add_scalars(lay, ty, &mut all)?;
    let floats = all.iter().filter(|s| s.float).count();
    let word = 8 * lay.ptr_bytes;
    let words_of = |s: &Scalar| if s.float { 0 } else { s.bits.div_ceil(word) as usize };
    let words: usize = all.iter().map(words_of).sum();
    // The registers of these on x86 are those of no other float.
    if matches!(lay.abi, Abi::SysV | Abi::Win64 | Abi::I386) && all.iter().any(|s| s.float && matches!(s.bits, 16 | 80))
    {
        return Ok(false);
    }
    Ok(match lay.abi {
        Abi::Wasm => unreachable!("said above"),
        Abi::SysV | Abi::Win64 => words > 3 || floats > 4,
        Abi::I386 => words > 3 || floats > 2,
        Abi::Aapcs64 | Abi::Apple64 | Abi::WinA64 => words > 8 || floats > 8,
        Abi::Lp64d | Abi::La64 | Abi::Ilp32d => words + floats > 2,
        Abi::N64 => {
            let mut taken = 0;
            let short = all.iter().filter(|s| !s.float).any(|s| {
                taken += words_of(s);
                taken > if s.bits <= 32 { 4 } else { 2 }
            });
            short || floats > 2
        }
        Abi::Elfv2 => words > 4 || floats > 8,
        // An integer of another width above 64 bits is there or not by the
        // processor: refused.
        Abi::S390x if all.iter().any(|s| !s.float && s.bits > 64 && s.bits != 128) => false,
        Abi::S390x => all.iter().any(|s| !s.float && s.bits == 128) || words > 4 || floats > 4,
        Abi::V9 => {
            // The bytes of the results before each, a `float` taking four.
            let mut at = 0usize;
            all.iter().any(|s| {
                if s.float && s.bits == 32 {
                    at += 4;
                    return at > 128;
                }
                at = at.next_multiple_of(8) + if s.float { 8 } else { 8 * words_of(s) };
                at > if s.float { 128 } else { 48 }
            })
        }
        Abi::AapcsVfp if !base => {
            let singles = all.iter().filter(|s| s.float && s.bits < 64).count();
            words > 4 || singles + 2 * (floats - singles) > 16
        }
        Abi::AapcsVfp | Abi::AapcsSoftfp => {
            let bits: usize = all.iter().filter(|s| s.float).map(|s| s.bits.div_ceil(32) as usize).sum();
            words + bits > 4
        }
    })
}

/// Whether LLVM passes a value of a type without a vector otherwise than
/// RYVEX does: with a function of another module they would not meet. The
/// arguments are one of [`parts`]; a result that goes through memory
/// ([`through_memory`]) is as LLVM's.
///
/// A front-end that follows the convention of C writes none of these.
///
/// - Results: two floats on i686 are in st0 and st1, more than two on x86-64
///   in xmm0, xmm1, st0 and st1; on ARMv7 a `float` takes the free half of
///   the register of another, which RYVEX does for floats alone, and in a
///   function that follows the base standard (`base`) a `double` starts at an
///   even register.
/// - An integer whose bits do not fill its words has any bits above them, on
///   the targets where it goes by its address or in words that are not two;
///   an integer of more than two words starts at an even register on
///   AArch64.
/// - The narrow integers of an aggregate on Apple Silicon: see [`parts`].
/// - An array of `i128` is kept together on AArch64, and one of small integers
///   shares registers on PowerPC64 and ARMv7, as two `float`s in a row of an
///   array of structures do on PowerPC64.
pub fn unlike_llvm(lay: &Layout, ty: &Ty, result: bool, base: bool) -> Result<bool, Error> {
    let abi = lay.abi;
    // Those are for `split_vectors` to say.
    if has_vector(lay, ty, false)? {
        return Ok(false);
    }
    let resolved = lay.resolve(ty)?;
    let mut all = vec![];
    add_scalars(lay, ty, &mut all)?;
    // The last word of such an integer is at no multiple of 8 of its memory on
    // the big-endian targets, two of which load no such word.
    let cut = |s: &Scalar| !s.float && s.bits > 64 && !s.bits.is_multiple_of(64);
    if matches!(abi, Abi::N64 | Abi::V9) && lay.order == ByteOrder::Big && all.iter().any(cut) {
        return Ok(true);
    }
    // Every word of an integer is an `i64` there, its last bits too.
    if abi == Abi::Wasm {
        return Ok(all.iter().any(cut));
    }
    let floats = all.iter().filter(|s| s.float).count();
    if result {
        if through_memory(lay, ty, base)? {
            return Ok(false);
        }
        let singles = all.iter().filter(|s| s.float && s.bits == 32).count();
        return Ok(match abi {
            Abi::I386 => floats > 1,
            Abi::S390x => all.iter().any(|s| s.bits > 64),
            Abi::AapcsVfp if !base => singles > 1 && singles < all.len(),
            Abi::AapcsVfp | Abi::AapcsSoftfp => {
                let mut words = 0;
                all.iter().any(|s| {
                    let odd = s.float && s.bits == 64 && words % 2 == 1;
                    words += s.bits.div_ceil(32);
                    odd
                })
            }
            _ => false,
        });
    }
    let element = match resolved {
        Ty::Array(n, e) if *n > 1 => match lay.resolve(e)? {
            Ty::Int(b) => Some(*b),
            _ => None,
        },
        _ => None,
    };
    let bits = if let Ty::Int(b) = resolved { *b } else { 0 };
    Ok(match abi {
        Abi::Lp64d | Abi::La64 => by_address(lay, ty).is_none() && all.iter().any(|s| s.bits > 128),
        Abi::Aapcs64 | Abi::Apple64 | Abi::WinA64 => {
            let array = matches!(resolved, Ty::Array(..));
            let narrow = abi == Abi::Apple64 && matches!(resolved, Ty::Struct(..)) && all.iter().any(|s| s.bits < 32);
            bits > 128 || array && all.iter().any(|s| !s.float && s.bits > 64) || narrow
        }
        Abi::S390x | Abi::Ilp32d => by_address(lay, ty).is_none() && all.iter().any(|s| !s.float && s.bits > 64),
        Abi::Elfv2 => {
            // Of words, or of floats of one type.
            let alike = |s: &Scalar| s.float == all[0].float && s.bits == all[0].bits;
            let words = |s: &Scalar| alike(s) && (s.float || s.bits == 64);
            let array = matches!(resolved, Ty::Array(..));
            array && (all.iter().any(cut) || all.len() > 1 && element != Some(128) && !all.iter().all(words))
        }
        Abi::I386 => matches!(bits, 97..=127) || bits == 128 && lay.align(ty)? != 16,
        Abi::AapcsVfp | Abi::AapcsSoftfp => bits > 64 && bits != 128 || element.is_some_and(|b| !matches!(b, 32 | 64)),
        _ => false,
    })
}

/// Starts the values that the convention aligns on 16 bytes at an even
/// place, with a word before those that would start at an odd one. The
/// places are the integer registers and then the words of the stack.
///
/// - RISC-V and LoongArch: a variable argument aligned on 16 bytes (an
///   `i128`), which a `va_list` looks for at an address so aligned. A named
///   one takes the next two places, whatever they are while a register is
///   left, and is aligned on the stack.
/// - ELFv2: a structure aligned on 16 bytes, which clang passes as an array
///   (`[2 x i128]`, aligned whatever the data layout says of `i128`), or in
///   memory (`byval`). An `i128` alone is not aligned.
/// - SPARC64: any argument aligned on 16 bytes (an `i128`), named or
///   variable, as LLVM 20 and later pass it, and as the `va_arg` of their
///   clang looks for it. Their data layout says so (`i128:128`); before,
///   an `i128` was aligned on 8 bytes and took the next two places, which
///   [`Layout::align`] gives too for a layout without `i128:128`. Every
///   value takes places there, floats included.
///
/// `types` are the LLVM types of the arguments, of which `named` are not
/// variable.
pub fn align(lay: &Layout, types: &[&Ty], passes: &mut [Pass], named: usize) -> Result<(), Error> {
    let abi = lay.abi;
    if !matches!(abi, Abi::Lp64d | Abi::La64 | Abi::Elfv2 | Abi::V9) {
        return Ok(());
    }
    let (_, float_regs) = arg_regs(abi);
    let (mut places, mut floats) = (0, 0);
    for (i, (ty, pass)) in types.iter().zip(passes.iter_mut()).enumerate() {
        let wanted = match (abi, &*pass) {
            (Abi::Elfv2, Pass::ByVal { align, .. }) => *align >= 16,
            (Abi::Elfv2, Pass::Leaves(_)) => match lay.resolve(ty)? {
                Ty::Array(_, e) => *lay.resolve(e)? == Ty::Int(128) || lay.align(ty)? == 16,
                _ => false,
            },
            (Abi::V9, Pass::Leaves(_)) => lay.align(ty)? == 16,
            // Past the 8 registers, a place is a word of the stack.
            (_, Pass::Leaves(_)) => (i >= named || places >= 8) && lay.align(ty)? == 16,
            _ => false,
        };
        if wanted && places % 2 == 1 {
            *pass = Pass::Padded(Box::new(pass.clone()));
        }
        for piece in pass.pieces() {
            if !matches!(abi, Abi::Elfv2 | Abi::V9) && piece.ty.is_float() && floats < float_regs {
                floats += 1;
            } else if !piece.joined {
                places += 1;
            }
        }
    }
    Ok(())
}

/// The RYVEX parameters of a list of pieces, in the order that puts each
/// where the C convention wants it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Placed {
    pub types: Vec<Type>,
    /// For each piece, its index in `types`.
    pub order: Vec<usize>,
    /// Dummy parameters, filling registers: (index, type).
    pub pads: Vec<(usize, Type)>,
    /// For a variadic function: the parameter in each integer register, and
    /// in each float register, in the order of the registers.
    pub int_regs: Vec<usize>,
    pub float_regs: Vec<usize>,
    /// For a variadic function: the words of the registers the named
    /// parameters leave to the variable arguments, where `va_list` is a
    /// pointer: the positions after them in the registers where each
    /// argument has a position, the integer registers left elsewhere.
    pub va_words: Vec<usize>,
    /// For a variadic function: where its variable arguments start, in
    /// bytes from its arguments on the stack ([`ryvex_ir::Inst::StackArgs`]):
    /// past the named parameters there, or, where the variable arguments
    /// may come in registers (`va_words`), at the first of those, which the
    /// function saves right below its arguments on the stack, so that a
    /// `va_list` that is a pointer walks them all as one area, as many as
    /// a caller gives. Where `va_list` is a structure, where its words on
    /// the stack start.
    pub va_start: i64,
}

/// Places pieces; `variadic` reserves every register for the variadic
/// arguments of a definition, which reads those on the stack from their
/// address ([`Placed::va_start`]), as many as it was given. With
/// `sret`, the first piece is the address of the result, which takes no
/// argument register (AArch64 passes it in x8): it stays first.
pub fn place(abi: Abi, pieces: &[Piece], variadic: bool, sret: bool) -> Placed {
    if sret {
        let mut p = place(abi, &pieces[1..], variadic, false);
        p.types.insert(0, pieces[0].ty);
        p.order = std::iter::once(0).chain(p.order.iter().map(|i| i + 1)).collect();
        p.pads.iter_mut().for_each(|(i, _)| *i += 1);
        for v in [&mut p.int_regs, &mut p.float_regs, &mut p.va_words] {
            v.iter_mut().for_each(|i| *i += 1);
        }
        return p;
    }
    if abi == Abi::Elfv2 && !variadic && pieces.iter().any(|p| p.joined) {
        return place_packed(pieces);
    }
    if !variadic && pieces.iter().all(|p| !p.stack) {
        return Placed {
            types: pieces.iter().map(|p| p.ty).collect(),
            order: (0..pieces.len()).collect(),
            ..Placed::default()
        };
    }
    if abi == Abi::WinA64 && variadic {
        return place_windows_variadic(pieces);
    }
    if let Some(registers) = abi.positions() {
        // The named parameters, then a word for each position left in the
        // registers; the positions of the stack follow those of the
        // registers.
        let mut placed = Placed {
            types: pieces.iter().map(|p| p.ty).collect(),
            order: (0..pieces.len()).collect(),
            va_start: 8 * (pieces.len() as i64 - registers as i64),
            ..Placed::default()
        };
        for _ in pieces.len()..registers {
            placed.va_words.push(placed.types.len());
            placed.types.push(Type::I64);
        }
        return placed;
    }
    let (ni_max, nf_max) = arg_regs(abi);
    let (mut ni, mut nf) = (0, 0);
    let in_reg: Vec<bool> = pieces
        .iter()
        .map(|p| {
            if p.stack {
                false
            } else if in_float_reg(p.ty) && nf < nf_max {
                nf += 1;
                true
            } else if (!in_float_reg(p.ty) || abi.floats_overflow_to_ints()) && ni < ni_max {
                ni += 1;
                true
            } else {
                false
            }
        })
        .collect();
    let mut placed = Placed { order: vec![0; pieces.len()], ..Placed::default() };
    for (i, p) in pieces.iter().enumerate().filter(|(i, _)| in_reg[*i]) {
        placed.order[i] = placed.types.len();
        placed.types.push(p.ty);
    }
    for _ in ni..ni_max {
        placed.pads.push((placed.types.len(), Type::I64));
        placed.types.push(Type::I64);
    }
    // Windows on ARM64 calls a function of the C library with variable
    // arguments with every argument in integer registers, then on the
    // stack: there a dummy float would take a word of the stack. The
    // arguments of such calls are all integers.
    let floats = abi != Abi::WinA64 || variadic || pieces.iter().any(|p| p.ty.is_float());
    for _ in nf..if floats { nf_max } else { nf } {
        // A `va_list` finds a vector register whole on these two.
        let kept =
            if variadic && matches!(abi, Abi::SysV | Abi::Aapcs64) { Type::Vector(Lane::F64) } else { Type::F64 };
        placed.pads.push((placed.types.len(), kept));
        placed.types.push(kept);
    }
    for (i, p) in pieces.iter().enumerate().filter(|(i, _)| !in_reg[*i]) {
        placed.order[i] = placed.types.len();
        placed.types.push(p.ty);
    }
    if variadic {
        // The registers, as the backend's convention assigns them.
        for (i, t) in placed.types.iter().enumerate() {
            if in_float_reg(*t) && placed.float_regs.len() < nf_max {
                placed.float_regs.push(i);
            } else if (!in_float_reg(*t) || abi.floats_overflow_to_ints()) && placed.int_regs.len() < ni_max {
                placed.int_regs.push(i);
            }
        }
        // The bytes of the stack the named parameters take: a word each,
        // on Apple Silicon the size of its type.
        let apple = abi == Abi::Apple64;
        let stack = pieces.iter().zip(&in_reg).filter(|(_, r)| !**r).fold(0, |at: u64, (p, _)| {
            let size = if apple || p.ty.is_vector() { u64::from(p.ty.bytes()) } else { 8 };
            at.next_multiple_of(size) + size
        });
        placed.va_start = stack.next_multiple_of(8) as i64;
        // RISC-V and LoongArch: the integer registers left, then the stack.
        if matches!(abi, Abi::Lp64d | Abi::La64) && ni < ni_max {
            placed.va_words = placed.int_regs[ni..].to_vec();
            placed.va_start = 8 * (ni as i64 - ni_max as i64);
        }
    }
    placed
}

/// A function with variable arguments of Windows on ARM64, whose pieces are
/// all integers: the named ones in x0 to x7 then on the stack, and a word
/// for each register left; the words of the stack follow those of the
/// registers. A value that went whole to the stack while registers were
/// left closed them: the variable arguments come after it, on the stack.
fn place_windows_variadic(pieces: &[Piece]) -> Placed {
    let (registers, _) = arg_regs(Abi::WinA64);
    let mut placed = Placed::default();
    let mut taken = 0;
    for p in pieces {
        if p.stack {
            while taken < registers {
                placed.pads.push((placed.types.len(), Type::I64));
                placed.types.push(Type::I64);
                taken += 1;
            }
        }
        placed.order.push(placed.types.len());
        placed.types.push(p.ty);
        taken += 1;
    }
    placed.va_start = 8 * (taken as i64 - registers as i64);
    for _ in taken..registers {
        placed.va_words.push(placed.types.len());
        placed.types.push(Type::I64);
    }
    placed
}

/// Refuses the arguments [`place_packed`] has no place for: once the 13
/// float registers are taken, a `float` or a `double` goes in the doubleword
/// of its position, where a pair counts for one and in the list of the
/// backend for two.
pub fn check_packed(abi: Abi, pieces: &[Piece]) -> Result<(), Error> {
    let floats = pieces.iter().filter(|p| p.ty.is_float()).count();
    if abi == Abi::Elfv2 && floats > 13 && pieces.iter().any(|p| p.joined) {
        return Err(Error::new(0, "more than 13 floats with a structure of floats among the arguments (PowerPC64)"));
    }
    Ok(())
}

/// ELFv2 with structures of `float`s: an integer is in the register or the
/// doubleword of the stack of its position, counted in the doublewords the
/// values before it take, two `float`s of a structure taking one; a float
/// is in the next float register wherever it is in the list. The backend
/// gives each value of the list one position: the integers are put at
/// theirs, the floats in the places left, in order.
fn place_packed(pieces: &[Piece]) -> Placed {
    let mut slots: Vec<Option<usize>> = vec![];
    let mut position = 0;
    for (i, p) in pieces.iter().enumerate() {
        if p.joined {
            continue;
        }
        if !p.ty.is_float() {
            slots.resize(slots.len().max(position + 1), None);
            slots[position] = Some(i);
        }
        position += 1;
    }
    for (i, _) in pieces.iter().enumerate().filter(|(_, p)| p.ty.is_float()) {
        match slots.iter().position(|s| s.is_none()) {
            Some(free) => slots[free] = Some(i),
            None => slots.push(Some(i)),
        }
    }
    let mut placed = Placed { order: vec![0; pieces.len()], ..Placed::default() };
    for (at, i) in slots.into_iter().enumerate() {
        let i = i.expect("as many floats as places left");
        placed.order[i] = at;
        placed.types.push(pieces[i].ty);
    }
    placed
}

/// How the result of a function is brought to the form its convention
/// gives it, when that is not the form of its type.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RetForm {
    /// A narrow integer extended to `to`, as `signext` or `zeroext` says.
    Widened { signed: bool, bits: u32, to: Type },
    /// The integers narrower than a doubleword among the results (`inreg`,
    /// big-endian MIPS) are in the upper bits of theirs.
    Upper,
    /// The results of 32 bits on SPARC64 share doublewords: those of a
    /// structure of C (`inreg`), as among the parameters, else the `float`s
    /// alone: see [`packed`].
    Packed { inreg: bool },
    /// ARMv7, a function with variable arguments: the floats among the
    /// results are the integers of their bits, in r0 and r1.
    Bits,
    /// ARMv7: a homogeneous aggregate of `float`s, in s0 to s15, which the
    /// backend returns two by two as the `double` of their bits (s0 and s1
    /// are d0), the last one alone as a `float`.
    FloatPairs,
    /// x86-64 System V: a value with a `<2 x float>` in it, whose two
    /// floats are one `f64` of their bits, or a vector of 1 to 4 `half`s
    /// (see [`sse_values`]).
    FloatVectors,
    /// i686: a `half`, in the low half of xmm0.
    HalfXmm,
    /// i686: a vector of 4 or 8 bytes in the low half of xmm0, as the `f64`
    /// of its bits (see [`low_xmm`]).
    LowXmm,
    /// Windows on x86-64: results that begin with two `double`s, each in a
    /// register of its own, xmm0 and xmm1. Two `f64` first are the halves of
    /// xmm0 for the backend (see [`RetForm::Xmm`]), so a zero is between
    /// them.
    Separate,
    /// i686: a float after an integer, in st0, where the backend puts a
    /// float that is the first result.
    FloatFirst,
    /// Windows on x86-64: a vector, whole in xmm0 (16 bytes at most), or
    /// in xmm0 and xmm1 (32 bytes): see [`xmm_parts`]. The results are the
    /// `f64` of the bits of its quadwords, two for each register, the low
    /// one first, which the backend puts in the halves of the registers
    /// (`ryvex_x64::lower::xmm_whole`); those past the end of a smaller
    /// vector are zeros.
    Xmm { parts: u64 },
    /// x86-64 and AArch64: a vector of 16 bytes, whole in xmm0 or v0, as a
    /// vector of the IR (see [`whole`]).
    Whole,
    /// x86-64 System V without AVX: a vector of 32 bytes ([`vector32`]) in
    /// xmm0 and xmm1, as the backend of LLVM returns it then, the low half
    /// first: two vectors of 16 bytes of the IR.
    Halves,
    /// AArch64: a vector of 8 bytes in d0, or the vectors of a homogeneous
    /// aggregate from v0 on (see [`neon`]).
    Neon,
    /// x86-64 System V and i686: an `x86_fp80`, in st0 (see
    /// [`crate::x87`]): no result of the IR.
    X87,
}

/// Whether a result has an `x86_fp80` in it; an error unless it is one: the
/// convention returns two in st0 and st1.
pub fn in_st0(lay: &Layout, ty: &Ty) -> Result<bool, Error> {
    fn has(lay: &Layout, ty: &Ty) -> Result<bool, Error> {
        Ok(match lay.resolve(ty)? {
            Ty::X86Fp80 => true,
            Ty::Array(_, e) | Ty::Vector(_, e) => has(lay, e)?,
            Ty::Struct(fields, _) => {
                for f in fields {
                    if has(lay, f)? {
                        return Ok(true);
                    }
                }
                false
            }
            _ => false,
        })
    }
    let whole = *lay.resolve(ty)? == Ty::X86Fp80;
    if !whole && has(lay, ty)? {
        return Err(Error::new(0, format!("a result of type {} is not supported", show(ty))));
    }
    if whole {
        // Refused where nothing computes it.
        lay.leaves(ty)?;
    }
    Ok(whole)
}

/// Windows on x86-64: the registers of SSE a vector of more than one
/// element takes, as the backend of LLVM legalizes it without AVX, `None`
/// for any other type. A vector of at most 16 bytes (`__m128`, and a
/// smaller one, widened) is one, a vector of 32 bytes (`__m256`) two. As
/// an argument, named or variable, each is the address of a copy of its
/// 16 bytes aligned to 16, in a position of its own; as a result, each is
/// whole in a register, from xmm0. clang returns an `__int128` so, as a
/// `<2 x i64>`; an `i128` of the IR itself the backend returns in rax and
/// rdx, as RYVEX does two `i64`. A vector of one element is its element.
pub fn xmm_parts(lay: &Layout, ty: &Ty) -> Result<Option<u64>, Error> {
    let resolved = lay.resolve(ty)?;
    let Ty::Vector(n, _) = resolved else { return Ok(None) };
    if lay.abi != Abi::Win64 || *n < 2 {
        return Ok(None);
    }
    match lay.size(resolved)? {
        0..=16 => Ok(Some(1)),
        17..=32 => Ok(Some(2)),
        size => Err(Error::new(
            0,
            format!("a vector of {size} bytes ({}) on Windows is not supported: 32 bytes at most", show(resolved)),
        )),
    }
}

/// The form of a result of type `ty` with the attributes `attrs`.
pub fn ret_form(lay: &Layout, ty: &Ty, attrs: &ParamAttrs) -> Result<Option<RetForm>, Error> {
    let abi = lay.abi;
    if abi.words32() {
        return crate::abi32::ret_form(lay, ty, attrs, false);
    }
    if *ty != Ty::Void && in_st0(lay, ty)? {
        return Ok(Some(RetForm::X87));
    }
    if *ty != Ty::Void && !float_pairs(lay, ty)?.is_empty() {
        return Ok(Some(RetForm::FloatVectors));
    }
    if whole(lay, ty).is_some() {
        return Ok(Some(RetForm::Whole));
    }
    if vector32(lay, ty).is_some() {
        return Ok(Some(RetForm::Halves));
    }
    if neon(lay, ty).is_some() {
        return Ok(Some(RetForm::Neon));
    }
    // RISC-V wants a signed result extended; the backend leaves the zeros
    // an unsigned one needs.
    let kept = abi.narrow_results() && !(abi == Abi::Lp64d && attrs.signext);
    if kept || *ty == Ty::Void {
        return Ok(None);
    }
    if let Some(parts) = xmm_parts(lay, ty)? {
        return Ok(Some(RetForm::Xmm { parts }));
    }
    if attrs.inreg && abi == Abi::V9 {
        let halves = lay.leaves(ty)?.iter().any(|l| is_half(l.ty));
        return Ok(halves.then_some(RetForm::Packed { inreg: true }));
    }
    if abi == Abi::V9 && lay.leaves(ty)?.iter().filter(|l| l.ty == Type::F32).count() > 1 {
        return Ok(Some(RetForm::Packed { inreg: false }));
    }
    if abi == Abi::Win64 && matches!(&lay.leaves(ty)?[..], [a, b, ..] if a.ty == Type::F64 && b.ty == Type::F64) {
        return Ok(Some(RetForm::Separate));
    }
    if attrs.inreg && abi == Abi::N64 && lay.order == ByteOrder::Big {
        let narrow = lay.leaves(ty)?.iter().any(|l| l.ty.is_int() && l.ty != Type::Ptr && l.bits < 64);
        return Ok(narrow.then_some(RetForm::Upper));
    }
    if let Ty::Int(b) = lay.resolve(ty)?
        && let Some(to) = widened(abi, *b, attrs)
    {
        return Ok(Some(RetForm::Widened { signed: attrs.signext, bits: *b, to }));
    }
    Ok(None)
}

/// The results of a function returning `ty`, in the form `form`: the first,
/// then the others, in the order of [`Layout::wire`].
pub fn results(lay: &Layout, ty: &Ty, form: Option<RetForm>) -> Result<(Option<Type>, Vec<Type>), Error> {
    if *ty == Ty::Void || form == Some(RetForm::X87) {
        return Ok((None, vec![]));
    }
    if let Some(RetForm::Widened { to, .. }) = form {
        return Ok((Some(to), vec![]));
    }
    if let Some(RetForm::Xmm { parts }) = form {
        return Ok((Some(Type::F64), vec![Type::F64; 2 * parts as usize - 1]));
    }
    if form == Some(RetForm::Whole) {
        return Ok((whole(lay, ty), vec![]));
    }
    if form == Some(RetForm::Halves) {
        let half = vector32(lay, ty).expect("a vector of 32 bytes").half();
        return Ok((Some(half), vec![half]));
    }
    if form == Some(RetForm::Neon) {
        let types: Vec<Type> = neon(lay, ty).expect("vectors").iter().map(|m| m.ty()).collect();
        return Ok((Some(types[0]), types[1..].to_vec()));
    }
    if lay.abi == Abi::Win64 {
        let resolved = lay.resolve(ty)?;
        if matches!(resolved, Ty::Int(65..=127) | Ty::Int(129..)) {
            return Err(Error::new(0, format!("a result of type {} is not supported on Windows", show(resolved))));
        }
    }
    let leaves = lay.crossing(ty)?;
    // i686: in xmm0, the second result of the IR there, where a float alone
    // is in st0.
    if form == Some(RetForm::HalfXmm) {
        return Ok((Some(Type::I32), vec![Type::F32]));
    }
    if form == Some(RetForm::LowXmm) {
        return Ok((Some(Type::I32), vec![Type::F64]));
    }
    if form == Some(RetForm::Bits) {
        let mut types = leaves.iter().map(|l| bits_of(l.ty));
        let first = types.next();
        return Ok((first, types.collect()));
    }
    if form == Some(RetForm::FloatPairs) {
        let n = leaves.len();
        let mut types = (0..n.div_ceil(2)).map(|i| if 2 * i + 1 < n { Type::F64 } else { Type::F32 });
        let first = types.next();
        return Ok((first, types.collect()));
    }
    if form == Some(RetForm::FloatVectors) {
        let types: Vec<Type> = sse_values(lay, ty)?.iter().map(|v| v.1).collect();
        let ints = types.iter().filter(|t| !t.is_float()).count();
        if ints > 2 || types.len() - ints > 2 {
            return Err(Error::new(0, "a result of more scalars than result registers".to_string()));
        }
        return Ok((types.first().copied(), types[1..].to_vec()));
    }
    let ints = leaves.iter().filter(|l| !l.ty.is_float()).count();
    let floats = leaves.len() - ints;
    // Those of x86-64 and i686 past them are in st0 and st1.
    let (most_ints, most_floats) = match lay.abi {
        Abi::SysV | Abi::Win64 => (3, 2),
        Abi::AapcsVfp => (8, 16),
        _ => (8, 8),
    };
    if ints > most_ints || floats > most_floats {
        return Err(Error::new(0, "a result of more scalars than result registers".to_string()));
    }
    if form == Some(RetForm::Separate) {
        return Ok((Some(Type::F64), std::iter::once(Type::F64).chain(leaves[1..].iter().map(|l| l.ty)).collect()));
    }
    if form == Some(RetForm::FloatFirst) {
        let (float, ints): (Vec<&Leaf>, Vec<&Leaf>) = leaves.iter().partition(|l| l.ty.is_float());
        return Ok((Some(float[0].ty), ints.iter().map(|l| l.ty).collect()));
    }
    if let Some(RetForm::Packed { inreg }) = form {
        let mut types = packed(lay, ty, inreg)?.into_iter().map(|(t, _)| t);
        let first = types.next();
        return Ok((first, types.collect()));
    }
    let upper = form == Some(RetForm::Upper);
    let ty_of = |l: &Leaf| if upper && l.ty.is_int() && l.ty != Type::Ptr { Type::I64 } else { l.ty };
    let mut types = lay.wire(&leaves).into_iter().map(|i| ty_of(&leaves[i]));
    let first = types.next();
    Ok((first, types.collect()))
}

/// WebAssembly: where the variable arguments of a call are in the buffer its
/// caller makes, and the size of that buffer. Each is at the next multiple
/// of its alignment, as the `va_arg` of clang looks for it: `values` are the
/// alignment of the type of each argument and the pieces it is divided
/// into, of which a narrow integer takes 4 bytes. The offsets are those of
/// the pieces, in order.
pub fn buffer(values: &[(u64, Vec<Type>)]) -> (Vec<u64>, u64) {
    let (mut offsets, mut at) = (vec![], 0u64);
    for (align, pieces) in values {
        for (k, t) in pieces.iter().enumerate() {
            let size = if matches!(t, Type::I64 | Type::F64) { 8 } else { 4 };
            at = at.next_multiple_of(if k == 0 { size.max(*align) } else { size });
            offsets.push(at);
            at += size;
        }
    }
    (offsets, at)
}

/// The doublewords of a result of SPARC64 whose halves are packed
/// ([`RetForm::Packed`]): for each, its type and the places of its leaves
/// in the order of [`Layout::wire`]. Two leaves of 32 bits in one
/// doubleword are one value, as [`halves`] pairs parameters.
///
/// Those of an `inreg` result are where they are in memory. In any other,
/// each value takes the next doubleword, but for a `float`, which takes the
/// next 4 bytes: `{ float, float }` is in f0 and f1.
pub fn packed(lay: &Layout, ty: &Ty, inreg: bool) -> Result<Vec<(Type, Vec<usize>)>, Error> {
    let leaves = lay.leaves(ty)?;
    let wire: Vec<Leaf> = lay.wire(&leaves).into_iter().map(|i| leaves[i]).collect();
    let mut out: Vec<(Type, Vec<usize>)> = vec![];
    if !inreg {
        for (place, l) in wire.iter().enumerate() {
            match out.last_mut() {
                Some((t @ Type::F32, places)) if l.ty == Type::F32 => {
                    *t = Type::F64;
                    places.push(place);
                }
                _ => out.push((l.ty, vec![place])),
            }
        }
        return Ok(out);
    }
    for (place, l) in wire.iter().enumerate() {
        if !is_half(l.ty) {
            out.push((l.ty, vec![place]));
            continue;
        }
        if l.offset % 8 == 4
            && let Some((t, places)) = out.last_mut()
            && places.len() == 1
            && is_half(wire[places[0]].ty)
            && wire[places[0]].offset + 4 == l.offset
        {
            if wire[places[0]].ty.is_float() != l.ty.is_float() {
                return Err(mixed_doubleword("a result"));
            }
            *t = if wire[places[0]].ty.is_float() { Type::F64 } else { Type::I64 };
            places.push(place);
            continue;
        }
        out.push((if l.ty.is_float() { Type::F64 } else { Type::I64 }, vec![place]));
    }
    Ok(out)
}

/// The refusal of a `float` and an `i32` in one doubleword of SPARC64: see
/// [`halves`].
fn mixed_doubleword(what: &str) -> Error {
    Error::new(
        0,
        format!(
            "a `float` and an `i32` in one doubleword of {what} (`inreg`, SPARC64) are not supported: \
             LLVM passes them in a float and an integer register, and the IR does not tell \
             `struct {{ float f; int i; }}` from a `float` and its padding"
        ),
    )
}

/// Whether a leaf that crosses a call is a `half` ([`Layout::crossing`]).
pub fn is_half_float(l: &Leaf) -> bool {
    l.ty == Type::F32 && l.bits == 16
}

/// Whether a scalar takes half a doubleword: an `i32` or a `float`.
fn is_half(t: Type) -> bool {
    matches!(t, Type::I32 | Type::F32)
}
