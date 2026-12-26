//! The calling conventions of the targets of 32-bit pointers: i686 (System
//! V i386), RISC-V 32 (ILP32D) and ARMv7 (AAPCS-VFP, the hard-float EABI).
//!
//! clang has lowered the C convention in the IR, for the code generator of
//! LLVM: what is left is the placement LLVM gives the scalars of the list,
//! which the backends of RYVEX give their own values the same way, and
//! what LLVM does with the aggregates it still sees.
//!
//! - **i686.** Every argument on the stack, in order, in words of 4 bytes:
//!   an `i64` or a `double` takes two, with no hole before them; `byval(T)`
//!   is the bytes of `T` in words. The address of a `sret` result is the
//!   first argument, which the callee takes off the stack itself (the
//!   `sret` flag of the IR), and gives back in eax. A function with variable
//!   arguments reads them after its named parameters, as many as it was
//!   given: `va_list` is a pointer that walks the words of the stack.
//!   `inreg` (the `regparm` of GCC) is refused. An `i128` starts at a
//!   multiple of 16, but not one that was in an aggregate. A result that
//!   goes through memory is as a `sret` one; rustc returns an `f32` or an
//!   `f64` as a vector of its bytes, in xmm0 ([`RetForm::LowXmm`]).
//! - **RISC-V 32.** Integers in a0 to a7, floats in fa0 to fa7 then in the
//!   integer registers left, then the stack, an `i64` or a `double` in two
//!   registers (one and a word of the stack when only a7 is left), or at a
//!   multiple of 8 of the stack. A variable argument is an integer, a float
//!   as its bits; one of 8 bytes aligned to 8 takes an even pair of
//!   registers, after a value that fills an odd one. A function with
//!   variable arguments receives the integer registers its named
//!   parameters leave, then reads the stack. An `i128` goes by the address
//!   of a copy.
//! - **ARMv7.** Integers in r0 to r3, an `i64` in an even pair, never split,
//!   then the stack in words of 4 bytes (8 at a multiple of 8 for an `i64`
//!   or a `double`); a `float` in the lowest free of s0 to s15, a `double`
//!   in the lowest free of d0 to d7, and once a float went to the stack no
//!   later float takes a register. clang writes an aggregate as an array of
//!   integers (`[3 x i32]`, `[2 x i64]` for one aligned to 8), which LLVM
//!   puts in consecutive registers from an even one when it is aligned to 8,
//!   split with the stack when nothing is there yet, else whole on the
//!   stack; a homogeneous aggregate of 1 to 4 `float`s or `double`s (a
//!   structure or an array of them) in consecutive float registers, else
//!   whole on the stack, the float registers closed then; `byval` as an
//!   array of integers. The values are given to the backend in another
//!   order, values the callee ignores in the holes, so that it puts each
//!   where LLVM does. The first word of an `i128` is in an even register or
//!   at a multiple of 8 of the stack, the others in the next places, which
//!   may be registers and then the stack ([`Pass::FourWords`]). A function with variable arguments, and every call
//!   of one, follows the base standard: no float register, a float as its
//!   bits, an array element by element; such a function receives the core
//!   registers its named parameters leave, then reads the stack. A
//!   homogeneous aggregate of `float`s is returned in s0 to s15, which the
//!   backend returns two by two as `double`s ([`RetForm::FloatPairs`]).
//!
//! On the three, `va_list` is a pointer, and a function with variable
//! arguments saves the words of the registers it receives right below its
//! arguments on the stack ([`ryvex_ir::Inst::StackArgs`]), where the
//! convention keeps room for them or the backend does: the variable
//! arguments are then one area, in the order and at the alignment they
//! have in memory, where the `va_arg` clang writes looks for them, as many
//! as a caller gives.

use crate::Error;
use crate::abi::{Abi, Pass, Placed, RetForm, bits_of, by_address, low_xmm, widened};
use crate::layout::{Layout, show};
use crate::llvm::{ParamAttrs, Ty};
use ryvex_ir::Type;

fn err<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error::new(0, msg))
}

/// What a type the targets of 32 bits do not pass is refused for.
fn refused(lay: &Layout, ty: &Ty) -> Result<(), Error> {
    let t = lay.resolve(ty)?;
    if matches!(t, Ty::Vector(..)) {
        return err(format!("a vector argument or result ({}) on a target of 32 bits is not supported", show(t)));
    }
    // clang gives a structure of `half`s as integers there, and RISC-V 32 as
    // its two scalars.
    if lay.abi != Abi::Ilp32d && matches!(t, Ty::Struct(..) | Ty::Array(..)) && lay.floated(t)?.is_some() {
        return err(format!("an aggregate with a half as an argument or a result ({}) is not supported", show(t)));
    }
    if lay.leaves(t)?.iter().any(|l| l.bits > 64) {
        return err(format!(
            "an integer of more than 64 bits as an argument or a result ({}) on a target of 32 bits is not supported",
            show(t)
        ));
    }
    Ok(())
}

/// How a parameter or an argument of type `ty` is passed. `variable`: an
/// argument among the variable ones; `base`: of a function with variable
/// arguments of ARMv7, which follows the base standard.
pub fn pass(lay: &Layout, ty: &Ty, attrs: &ParamAttrs, variable: bool, base: bool) -> Result<Pass, Error> {
    if let Some(a) = &attrs.unsupported {
        return err(format!("parameters `{a}` are not supported"));
    }
    let abi = lay.abi;
    if abi == Abi::I386 && attrs.inreg && attrs.sret.is_none() {
        return err("`inreg` arguments (the regparm convention) are not supported on i686");
    }
    if let Some(t) = &attrs.byval {
        if abi == Abi::Ilp32d {
            return err("a `byval` argument on RISC-V 32 is not supported (clang passes the address of a copy)");
        }
        // The stack of i686 aligns them on 4 bytes, clang for ARMv7 on 4 or 8.
        let align = if abi == Abi::I386 { 4 } else { lay.align(t)?.clamp(4, 8) };
        return Ok(Pass::ByVal32 { size: lay.size(t)?, align });
    }
    refused(lay, ty)?;
    if let Ty::Int(b) = lay.resolve(ty)?
        && let Some(to) = widened(abi, *b, attrs)
    {
        return Ok(Pass::Widened { signed: attrs.signext, bits: *b, to });
    }
    if let Some(size) = by_address(lay, ty) {
        return Ok(Pass::Indirect { size });
    }
    if matches!(abi, Abi::AapcsVfp | Abi::AapcsSoftfp) && *lay.resolve(ty)? == Ty::Int(128) {
        return Ok(Pass::FourWords);
    }
    let leaves = lay.crossing(ty)?;
    let as_bits = match abi {
        Abi::Ilp32d => variable,
        Abi::AapcsVfp | Abi::AapcsSoftfp => base,
        _ => false,
    };
    if as_bits && leaves.iter().any(|l| l.ty.is_float()) {
        return Ok(Pass::Bits(leaves.iter().map(|l| l.ty).collect()));
    }
    Ok(Pass::Leaves(leaves))
}

/// The form of a result: an integer narrower than 32 bits extended as its
/// attribute says; on ARMv7 the floats of a function with variable
/// arguments as their bits (`base`), and a homogeneous aggregate of
/// `float`s in pairs.
pub fn ret_form(lay: &Layout, ty: &Ty, attrs: &ParamAttrs, base: bool) -> Result<Option<RetForm>, Error> {
    if *ty == Ty::Void {
        return Ok(None);
    }
    if low_xmm(lay, ty)? {
        return Ok(Some(RetForm::LowXmm));
    }
    refused(lay, ty)?;
    if crate::abi::in_st0(lay, ty)? {
        return Ok(Some(RetForm::X87));
    }
    let t = lay.resolve(ty)?;
    if let Ty::Int(b) = t
        && let Some(to) = widened(lay.abi, *b, attrs)
    {
        return Ok(Some(RetForm::Widened { signed: attrs.signext, bits: *b, to }));
    }
    if lay.abi == Abi::I386 && *t == Ty::Half {
        return Ok(Some(RetForm::HalfXmm));
    }
    if lay.abi == Abi::Ilp32d {
        return Ok(None);
    }
    let leaves = lay.crossing(t)?;
    if base {
        return Ok(leaves.iter().any(|l| l.ty.is_float()).then_some(RetForm::Bits));
    }
    if lay.abi == Abi::I386 {
        let after = leaves.iter().filter(|l| l.ty.is_float()).count() == 1 && !leaves[0].ty.is_float();
        return Ok(after.then_some(RetForm::FloatFirst));
    }
    let aggregate = matches!(t, Ty::Struct(..) | Ty::Array(..));
    let floats = (2..=16).contains(&leaves.len()) && leaves.iter().all(|l| l.ty == Type::F32);
    Ok((aggregate && floats).then_some(RetForm::FloatPairs))
}

/// Places the pieces of the arguments of a call, or of the parameters of
/// a function: `types` and `passes` are those of the arguments, of which
/// `named` are not variable. `base`: the function has variable arguments,
/// on ARMv7. `variadic`: the definition of a function with variable
/// arguments, which receives the words of [`Placed::va_words`] and finds
/// the others from [`Placed::va_start`].
pub fn place(
    lay: &Layout,
    types: &[&Ty],
    passes: &[Pass],
    named: usize,
    base: bool,
    variadic: bool,
) -> Result<Placed, Error> {
    match lay.abi {
        Abi::I386 => place_i386(lay, types, passes, variadic),
        Abi::Ilp32d => place_ilp32d(lay, types, passes, named, variadic),
        _ => place_arm(lay, types, passes, base, variadic),
    }
}

/// The bytes a value takes among the arguments of i686.
fn i386_bytes(t: Type) -> u64 {
    if matches!(t, Type::I64 | Type::F64) { 8 } else { 4 }
}

fn place_i386(lay: &Layout, types: &[&Ty], passes: &[Pass], variadic: bool) -> Result<Placed, Error> {
    let mut placed = Placed::default();
    let mut off = 0;
    for (ty, pass) in types.iter().zip(passes) {
        // An `i128` is aligned as its type is, but not one that was in an
        // aggregate ([`crate::abi::parts`]).
        let align = match pass {
            Pass::ByVal32 { align, .. } => *align,
            _ if *lay.resolve(ty)? == Ty::Int(128) => lay.align(ty)?,
            _ => 4,
        };
        while off % align != 0 {
            placed.pads.push((placed.types.len(), Type::I32));
            placed.types.push(Type::I32);
            off += 4;
        }
        for piece in pass.pieces() {
            placed.order.push(placed.types.len());
            placed.types.push(piece.ty);
            off += i386_bytes(piece.ty);
        }
    }
    if variadic {
        placed.va_start = off as i64;
    }
    Ok(placed)
}

/// Where the RISC-V 32 backend puts the values of a list, as ILP32D does
/// for its scalars: the integer registers taken, the float ones, and the
/// bytes of the stack.
#[derive(Clone, Copy, Debug, Default)]
struct Rv32 {
    ni: u64,
    nf: u64,
    stack: u64,
}

impl Rv32 {
    fn place(&mut self, t: Type) {
        if t.is_float() && self.nf < 8 {
            self.nf += 1;
        } else if !matches!(t, Type::I64 | Type::F64) {
            if self.ni < 8 {
                self.ni += 1;
            } else {
                self.stack += 4;
            }
        } else if self.ni <= 6 {
            self.ni += 2;
        } else if self.ni == 7 {
            self.ni = 8;
            self.stack += 4;
        } else {
            self.stack = self.stack.next_multiple_of(8) + 8;
        }
    }
}

fn place_ilp32d(lay: &Layout, types: &[&Ty], passes: &[Pass], named: usize, variadic: bool) -> Result<Placed, Error> {
    let mut placed = Placed::default();
    let mut at = Rv32::default();
    for (i, (ty, pass)) in types.iter().zip(passes).enumerate() {
        for (k, piece) in pass.pieces().into_iter().enumerate() {
            // A variable argument of 8 bytes aligned to 8 starts at an even
            // register.
            let aligned = i >= named && k == 0 && piece.ty == Type::I64 && lay.align(ty)? >= 8;
            if aligned && at.ni < 8 && at.ni % 2 == 1 {
                placed.pads.push((placed.types.len(), Type::I32));
                placed.types.push(Type::I32);
                at.place(Type::I32);
            }
            placed.order.push(placed.types.len());
            placed.types.push(piece.ty);
            at.place(piece.ty);
        }
    }
    if variadic {
        // The integer registers left, saved right below the stack, which
        // the named parameters reach only once they are all taken.
        placed.va_start = (4 * at.ni + at.stack) as i64 - 32;
        for _ in at.ni..8 {
            placed.va_words.push(placed.types.len());
            placed.types.push(Type::I32);
        }
    }
    Ok(placed)
}

/// Where the AAPCS puts a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loc {
    /// A core register, r0 to r3; an `i64` takes this one and the next.
    Core(u32),
    /// A float register by the number of its first `s` register.
    Vfp(u32),
    /// The stack, this many bytes above the stack pointer of the call.
    Stack(u32),
}

/// The allocation of the AAPCS: the next core register, the next byte of
/// the stack, and the `s` registers taken (all of them once a float went to
/// the stack).
#[derive(Clone, Copy, Debug, Default)]
struct Arm {
    ncrn: u32,
    nsaa: u32,
    s: u16,
}

impl Arm {
    fn stack(&mut self, size: u32, align: u32) -> u32 {
        self.nsaa = self.nsaa.next_multiple_of(align) + size;
        self.nsaa - size
    }

    /// An integer: an `i64` in an even pair of registers, never split, else
    /// 8 bytes of the stack at a multiple of 8.
    fn integer(&mut self, t: Type) -> Loc {
        if t != Type::I64 {
            if self.ncrn < 4 {
                self.ncrn += 1;
                return Loc::Core(self.ncrn - 1);
            }
            return Loc::Stack(self.stack(4, 4));
        }
        self.ncrn = self.ncrn.next_multiple_of(2);
        if self.ncrn <= 2 {
            self.ncrn += 2;
            return Loc::Core(self.ncrn - 2);
        }
        self.ncrn = 4;
        Loc::Stack(self.stack(8, 8))
    }

    /// `n` consecutive float registers of a kind, the lowest free ones.
    fn vfp(&mut self, n: u32, double: bool) -> Option<u32> {
        let (step, count) = if double { (2, 2 * n) } else { (1, n) };
        let mask = ((1u32 << count) - 1) as u16;
        let first = (0..=16 - count).step_by(step).find(|&s| self.s & (mask << s) == 0)?;
        self.s |= mask << first;
        Some(first)
    }

    /// A float alone: in a register of its kind, else on the stack, and no
    /// later float takes a register.
    fn float(&mut self, t: Type) -> Loc {
        if let Some(s) = self.vfp(1, t == Type::F64) {
            return Loc::Vfp(s);
        }
        self.s = u16::MAX;
        let size = t.bytes();
        Loc::Stack(self.stack(size, size))
    }

    /// The words of an aggregate (`dw`: aligned to 8 bytes, from an even
    /// register and a multiple of 8 of the stack): in the core registers
    /// left, split with the stack when nothing is on the stack yet, else
    /// all on the stack.
    fn words(&mut self, n: u32, dw: bool) -> Vec<Loc> {
        if dw {
            self.ncrn = self.ncrn.next_multiple_of(2).min(4);
        }
        if n <= 4 - self.ncrn || (self.ncrn < 4 && self.nsaa == 0) {
            return (0..n)
                .map(|_| {
                    if self.ncrn < 4 {
                        self.ncrn += 1;
                        Loc::Core(self.ncrn - 1)
                    } else {
                        Loc::Stack(self.stack(4, 4))
                    }
                })
                .collect();
        }
        self.ncrn = 4;
        let at = self.stack(4 * n, if dw { 8 } else { 4 });
        (0..n).map(|i| Loc::Stack(at + 4 * i)).collect()
    }
}

/// The places of the pieces of an argument of ARMv7.
fn arm_locs(lay: &Layout, ty: &Ty, pass: &Pass, base: bool, at: &mut Arm) -> Result<Vec<Loc>, Error> {
    Ok(match pass {
        Pass::ByVal32 { size, align } => at.words(size.div_ceil(4) as u32, *align >= 8),
        Pass::Widened { .. } => vec![at.integer(Type::I32)],
        // The first from an even register or a multiple of 8 of the stack,
        // each of the others at the next place, a register while one is left.
        Pass::FourWords => {
            at.ncrn = at.ncrn.next_multiple_of(2).min(4);
            if at.ncrn == 4 {
                at.nsaa = at.nsaa.next_multiple_of(8);
            }
            (0..4).map(|_| at.integer(Type::I32)).collect()
        }
        Pass::Bits(types) => types.iter().map(|&t| at.integer(bits_of(t))).collect(),
        Pass::Leaves(leaves) => {
            let t = lay.resolve(ty)?;
            let aggregate = matches!(t, Ty::Struct(..) | Ty::Array(..));
            if !base && aggregate && !leaves.is_empty() {
                let first = leaves[0].ty;
                // A homogeneous aggregate of floats.
                if leaves.len() <= 4 && first.is_float() && leaves.iter().all(|l| l.ty == first) {
                    let (n, double) = (leaves.len() as u32, first == Type::F64);
                    if let Some(s) = at.vfp(n, double) {
                        let step = if double { 2 } else { 1 };
                        return Ok((0..n).map(|i| Loc::Vfp(s + step * i)).collect());
                    }
                    at.s = u16::MAX;
                    let size = first.bytes();
                    let start = at.stack(size * n, size);
                    return Ok((0..n).map(|i| Loc::Stack(start + size * i)).collect());
                }
                // An array of integers: consecutive words.
                if matches!(t, Ty::Array(_, e) if matches!(**e, Ty::Int(32 | 64)))
                    && leaves.iter().all(|l| matches!(l.ty, Type::I32 | Type::I64))
                {
                    let words: u32 = leaves.iter().map(|l| l.ty.bytes() / 4).sum();
                    let places = at.words(words, lay.align(t)? >= 8);
                    let mut w = 0;
                    return Ok(leaves
                        .iter()
                        .map(|l| {
                            let loc = places[w];
                            w += (l.ty.bytes() / 4) as usize;
                            loc
                        })
                        .collect());
                }
            }
            // Element by element.
            leaves
                .iter()
                .map(|l| {
                    if l.ty.is_float() && !base {
                        at.float(l.ty)
                    } else {
                        at.integer(if l.ty == Type::I64 { Type::I64 } else { Type::I32 })
                    }
                })
                .collect()
        }
        p => return err(format!("an argument passed as {p:?} on ARMv7")),
    })
}

/// The values of a list given to the ARMv7 backend in the order that puts
/// each where the AAPCS has it: those in core registers by register, those
/// in float registers by register, then those on the stack by address, with
/// values the callee ignores in the holes below each. Before the stack, the
/// core registers left are filled, and the float registers too when a float
/// goes to the stack: the backend puts a value there only when the
/// registers of its kind are taken.
fn arm_order(values: &[(Type, Loc)]) -> Placed {
    enum Item {
        Value(usize),
        Pad(Type),
    }
    let mut items: Vec<Item> = vec![];
    let by = |key: fn(Loc) -> Option<u32>| {
        let mut v: Vec<(u32, usize)> = values.iter().enumerate().filter_map(|(i, x)| Some((key(x.1)?, i))).collect();
        v.sort();
        v
    };
    let mut r = 0;
    for (reg, i) in by(|l| if let Loc::Core(r) = l { Some(r) } else { None }) {
        while r < reg {
            items.push(Item::Pad(Type::I32));
            r += 1;
        }
        items.push(Item::Value(i));
        r += if values[i].0 == Type::I64 { 2 } else { 1 };
    }
    let mut taken = 0u16;
    for (s, i) in by(|l| if let Loc::Vfp(s) = l { Some(s) } else { None }) {
        for hole in 0..s {
            if taken & (1 << hole) == 0 {
                items.push(Item::Pad(Type::F32));
                taken |= 1 << hole;
            }
        }
        taken |= if values[i].0 == Type::F64 { 3 << s } else { 1 << s };
        items.push(Item::Value(i));
    }
    let stacked = by(|l| if let Loc::Stack(at) = l { Some(at) } else { None });
    if !stacked.is_empty() {
        while r < 4 {
            items.push(Item::Pad(Type::I32));
            r += 1;
        }
        if stacked.iter().any(|&(_, i)| values[i].0.is_float()) {
            for _ in taken.count_ones()..16 {
                items.push(Item::Pad(Type::F32));
            }
        }
    }
    let mut word = 0;
    for (off, i) in stacked {
        while word < off {
            items.push(Item::Pad(Type::I32));
            word += 4;
        }
        items.push(Item::Value(i));
        word += if matches!(values[i].0, Type::I64 | Type::F64) { 8 } else { 4 };
    }
    let mut placed = Placed { order: vec![0; values.len()], ..Placed::default() };
    for item in items {
        match item {
            Item::Value(i) => placed.order[i] = placed.types.len(),
            Item::Pad(t) => placed.pads.push((placed.types.len(), t)),
        }
        placed.types.push(match item {
            Item::Value(i) => values[i].0,
            Item::Pad(t) => t,
        });
    }
    placed
}

fn place_arm(lay: &Layout, types: &[&Ty], passes: &[Pass], base: bool, variadic: bool) -> Result<Placed, Error> {
    let mut at = Arm::default();
    let mut values = vec![];
    for (ty, pass) in types.iter().zip(passes) {
        let locs = arm_locs(lay, ty, pass, base, &mut at)?;
        values.extend(pass.pieces().into_iter().map(|p| p.ty).zip(locs));
    }
    let pieces = values.len();
    let mut va_start = 0;
    if variadic {
        // The core registers left, saved right below the stack, which the
        // named parameters reach only once they are all taken.
        va_start = i64::from(4 * at.ncrn + at.nsaa) - 16;
        values.extend((at.ncrn..4).map(|r| (Type::I32, Loc::Core(r))));
    }
    let mut placed = arm_order(&values);
    placed.va_words = placed.order.split_off(pieces);
    placed.va_start = va_start;
    Ok(placed)
}
