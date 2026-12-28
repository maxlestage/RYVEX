//! Types and calling convention: how Rust values map to RYVEX values, and how
//! rustc's `FnAbi` (the System V convention on x86-64, AAPCS64 on AArch64,
//! LP64D on RISC-V and LoongArch, ELFv2 on PowerPC) maps to the parameters
//! and results of RYVEX functions.
//!
//! rustc says how each argument is passed: a scalar, two, a structure cast
//! to registers of given classes, a pointer to a copy, a copy on the stack.
//! A RYVEX function takes scalars only, which the backend of the target puts
//! in the argument registers of their class, in order, then on the stack;
//! [`SysV`] (x86-64) and [`Registers`] (the others) cover what the
//! conventions want beyond that.

use rustc_abi::{
    BackendRepr, CanonAbi, Float, HasDataLayout, Integer, InterruptKind, Primitive, Reg, RegKind, Scalar, Size, X86Call,
};
use rustc_middle::ty::layout::TyAndLayout;
use rustc_middle::ty::{Ty, TyCtxt};
use rustc_target::callconv::{ArgAbi, ArgAttribute, ArgAttributes, CastTarget, FnAbi, IndirectMode, PassMode};
use ryvex_codegen::Arch;
use ryvex_ir::{Type, Value};

use crate::context::target_arch;

/// The RYVEX type of a scalar, if RYVEX has one (no 128-bit integers, no
/// half or quadruple floats).
pub fn scalar_type(s: Scalar) -> Option<Type> {
    primitive_type(s.primitive())
}

pub fn primitive_type(p: Primitive) -> Option<Type> {
    Some(match p {
        Primitive::Bool => Type::I8,
        Primitive::Int(i, _) => match i {
            Integer::I8 => Type::I8,
            Integer::I16 => Type::I16,
            Integer::I32 => Type::I32,
            Integer::I64 => Type::I64,
            Integer::I128 => return None,
        },
        Primitive::Float(f) => match f {
            Float::F32 => Type::F32,
            Float::F64 => Type::F64,
            _ => return None,
        },
        Primitive::Pointer(_) => Type::Ptr,
    })
}

/// How a value of a type is held when it is not in memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Repr {
    /// No bytes at all.
    Zst,
    /// One RYVEX value.
    Scalar(Type),
    /// Two RYVEX values, the second at the given offset.
    Pair(Type, Type, u32),
    /// Only in memory.
    Mem,
}

pub fn repr(layout: TyAndLayout<'_>) -> Repr {
    if layout.is_sized() && layout.size.bytes() == 0 {
        return Repr::Zst;
    }
    match layout.backend_repr {
        BackendRepr::Scalar(s) => match scalar_type(s) {
            Some(t) => Repr::Scalar(t),
            None => Repr::Mem,
        },
        BackendRepr::ScalarPair { a, b, b_offset } => match (scalar_type(a), scalar_type(b)) {
            (Some(ta), Some(tb)) => Repr::Pair(ta, tb, b_offset.bytes() as u32),
            _ => Repr::Mem,
        },
        _ => Repr::Mem,
    }
}

/// How the values of an argument are changed on their way to the registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conv {
    /// As they are.
    None,
    /// An integer narrower than a register extended with its sign to an
    /// `i64`: RISC-V and LoongArch want the whole register to hold an `i8`
    /// or an `i16`, PowerPC any integer.
    Sext,
    /// The same with zeros, on PowerPC: unsigned integers, and those the
    /// convention says nothing of. The callee reads the low bits only, as
    /// the code LLVM compiles may leave anything above them.
    Zext,
    /// Floats as the integers of their bits: the variable arguments of a
    /// RISC-V, LoongArch or PowerPC call go in the integer registers.
    FloatBits,
}

impl Conv {
    /// Whether narrow integers travel as an `i64`.
    pub fn widens(self) -> bool {
        matches!(self, Conv::Sext | Conv::Zext)
    }
}

/// An integer type narrower than a register.
fn is_narrow(t: Type) -> bool {
    matches!(t, Type::I8 | Type::I16 | Type::I32)
}

/// How one argument (or the result) crosses a call.
#[derive(Clone, Debug)]
pub enum ArgPass {
    /// Nothing is passed.
    Ignore,
    /// Values read from the bytes of the value: (type, offset). `cast` marks
    /// a `PassMode::Cast` or a structure copied to the stack, whose parts
    /// may reach past the size of the value. `pad` are values without
    /// meaning, each passed before the part of the given index, to fill the
    /// registers or the stack the convention of the target leaves unused
    /// (see [`Registers`] and [`SysV`]).
    Parts { parts: Vec<(Type, u32)>, cast: bool, pad: Vec<(usize, Type)>, conv: Conv },
    /// A pointer to the value.
    Indirect,
    /// A mode RYVEX does not implement (unsized values, vectors), with a
    /// description.
    Unsupported(String),
}

/// One value of a `Parts` as it is passed: a part, or a pad (its index in
/// `pad`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    Part(usize),
    Pad(usize),
}

/// The values of a `Parts` in the order they are passed.
pub fn slots(parts: &[(Type, u32)], pad: &[(usize, Type)]) -> Vec<Slot> {
    let mut out = vec![];
    for i in 0..=parts.len() {
        out.extend(pad.iter().enumerate().filter(|p| p.1.0 == i).map(|p| Slot::Pad(p.0)));
        if i < parts.len() {
            out.push(Slot::Part(i));
        }
    }
    out
}

/// The type a part of type `t` has in the signature.
pub fn passed_type(t: Type, conv: Conv) -> Type {
    match conv {
        Conv::None => t,
        Conv::Sext | Conv::Zext if is_narrow(t) => Type::I64,
        Conv::Sext | Conv::Zext => t,
        Conv::FloatBits => match t {
            Type::F32 => Type::I32,
            Type::F64 => Type::I64,
            t => t,
        },
    }
}

impl ArgPass {
    fn parts(parts: Vec<(Type, u32)>, cast: bool) -> ArgPass {
        ArgPass::Parts { parts, cast, pad: vec![], conv: Conv::None }
    }

    pub fn types(&self) -> Vec<Type> {
        match self {
            ArgPass::Ignore | ArgPass::Unsupported(_) => vec![],
            ArgPass::Parts { parts, pad, conv, .. } => slots(parts, pad)
                .into_iter()
                .map(|s| match s {
                    Slot::Part(i) => passed_type(parts[i].0, *conv),
                    Slot::Pad(j) => pad[j].1,
                })
                .collect(),
            ArgPass::Indirect => vec![Type::Ptr],
        }
    }
}

/// The types of a register of a `PassMode::Cast`, in RYVEX values: one, or
/// two for 16 bytes of integers.
fn reg_types(reg: Reg) -> Option<Vec<Type>> {
    let size = reg.size.bytes();
    Some(match reg.kind {
        RegKind::Integer => match size {
            1 => vec![Type::I8],
            2 => vec![Type::I16],
            3..=4 => vec![Type::I32],
            5..=8 => vec![Type::I64],
            9..=16 => vec![Type::I64, Type::I64],
            _ => return None,
        },
        RegKind::Float => match size {
            4 => vec![Type::F32],
            8 => vec![Type::F64],
            _ => return None,
        },
        // A small vector in the low bytes of an SSE register.
        RegKind::Vector { .. } => match size {
            4 => vec![Type::F32],
            8 => vec![Type::F64],
            _ => return None,
        },
        _ => return None,
    })
}

/// The parts of a `PassMode::Cast`: registers laid out like a `repr(C)`
/// struct, then the "rest" registers.
fn cast_parts(cast: &CastTarget, dl: &impl HasDataLayout) -> Option<Vec<(Type, u32)>> {
    let mut parts = vec![];
    let mut push = |reg: Reg, at: Size| -> Option<()> {
        let mut at = at.bytes() as u32;
        for t in reg_types(reg)? {
            parts.push((t, at));
            at += t.bytes();
        }
        Some(())
    };
    let mut off = Size::ZERO;
    for reg in &cast.prefix {
        off = off.align_to(reg.scratch_align(dl));
        push(*reg, off)?;
        off += reg.size;
    }
    let unit = cast.rest.unit;
    let mut at = match cast.rest_offset {
        Some(o) => o,
        None => off.align_to(unit.scratch_align(dl)),
    };
    let count = cast.rest.total.bytes().div_ceil(unit.size.bytes().max(1));
    for _ in 0..count {
        push(unit, at)?;
        at += unit.size;
    }
    Some(parts)
}

/// The parts of a scalar at `off`: one value, or the two halves of a
/// 128-bit integer (all the targets are little-endian).
fn scalar_parts(s: Scalar, off: u32) -> Option<Vec<(Type, u32)>> {
    match scalar_type(s) {
        Some(t) => Some(vec![(t, off)]),
        None if is_i128(s) => Some(vec![(Type::I64, off), (Type::I64, off + 8)]),
        None => None,
    }
}

fn is_i128(s: Scalar) -> bool {
    matches!(s.primitive(), Primitive::Int(Integer::I128, _))
}

/// Whether rustc says that nothing else reaches the memory of a pointer.
fn only_way(attrs: &ArgAttributes) -> bool {
    attrs.regular.contains(ArgAttribute::NoAlias)
}

/// Whether rustc says that a pointer is not null.
fn not_null(attrs: &ArgAttributes) -> bool {
    attrs.regular.contains(ArgAttribute::NonNull)
}

/// What rustc says of a parameter that is a pointer.
fn said(attrs: &ArgAttributes) -> [bool; 2] {
    [only_way(attrs), not_null(attrs)]
}

/// How an argument or result described by rustc crosses a call.
pub fn arg_pass<'tcx>(arg: &ArgAbi<'tcx, Ty<'tcx>>, arch: Arch, dl: &impl HasDataLayout) -> ArgPass {
    match &arg.mode {
        PassMode::Ignore => ArgPass::Ignore,
        PassMode::Direct(_) => match arg.layout.backend_repr {
            // 128-bit integers go in two 64-bit registers.
            BackendRepr::Scalar(s) => match scalar_parts(s, 0) {
                Some(parts) => ArgPass::parts(parts, false),
                None => ArgPass::Unsupported(format!("passing `{}` directly", arg.layout.ty)),
            },
            // RYVEX has no vector registers: SIMD vectors go by reference.
            // This only matches the convention of other RYVEX code, which
            // is enough for the vectors inside the standard library's
            // inlined code (an `extern "C"` function taking `__m128` is
            // not supported).
            BackendRepr::SimdVector { .. } => ArgPass::Indirect,
            _ => ArgPass::Unsupported(format!("passing `{}` directly", arg.layout.ty)),
        },
        PassMode::Pair(..) => match arg.layout.backend_repr {
            BackendRepr::ScalarPair { a, b, b_offset } => {
                match (scalar_parts(a, 0), scalar_parts(b, b_offset.bytes() as u32)) {
                    (Some(pa), Some(pb)) => ArgPass::parts([pa, pb].concat(), false),
                    _ => ArgPass::Unsupported(format!("passing the pair `{}`", arg.layout.ty)),
                }
            }
            _ => ArgPass::Unsupported(format!("passing the pair `{}`", arg.layout.ty)),
        },
        PassMode::Cast { cast, .. } => match cast_parts(cast, dl) {
            Some(parts) => ArgPass::parts(parts, true),
            None => ArgPass::Unsupported(format!("passing `{}` cast to {cast:?}", arg.layout.ty)),
        },
        PassMode::Indirect { mode: IndirectMode::Pointer, .. } => ArgPass::Indirect,
        // x86-64: a copy of the structure on the stack, which its bytes
        // fill 8 at a time (`SysV` puts them there).
        PassMode::Indirect { mode: IndirectMode::OnStack, .. } if arch == Arch::X86_64 => {
            let words = arg.layout.size.bytes().div_ceil(8) as u32;
            ArgPass::parts((0..words).map(|i| (Type::I64, 8 * i)).collect(), true)
        }
        PassMode::Indirect { .. } => ArgPass::Unsupported(format!("passing `{}` by value on the stack", arg.layout.ty)),
        PassMode::IndirectUnsized { .. } => {
            ArgPass::Unsupported(format!("passing the unsized `{}` by value", arg.layout.ty))
        }
    }
}

/// Parts of an argument the convention places together: `start..end`.
#[derive(Clone, Copy, Debug)]
struct Piece {
    start: usize,
    end: usize,
    /// Aligned to 16 bytes where it is passed: a 128-bit integer, or a
    /// structure cast to registers of 16 bytes or copied to the stack with
    /// that alignment.
    wide: bool,
    /// One structure, or a 128-bit integer: whole in registers or whole
    /// on the stack (on AArch64 and x86-64).
    block: bool,
    /// x86-64: a structure copied to the stack, whatever registers are
    /// left; its alignment there in 8-byte words.
    on_stack: Option<u32>,
}

/// The pieces of an argument: the halves of a pair are placed each on its
/// own, as two arguments.
fn pieces<'tcx>(arg: &ArgAbi<'tcx, Ty<'tcx>>, pass: &ArgPass) -> Vec<Piece> {
    let ArgPass::Parts { parts, .. } = pass else { return vec![] };
    let whole = |wide| Piece { start: 0, end: parts.len(), wide, block: parts.len() > 1, on_stack: None };
    match (&arg.mode, arg.layout.backend_repr) {
        (PassMode::Direct(_), BackendRepr::Scalar(s)) => vec![whole(is_i128(s))],
        (PassMode::Pair(..), BackendRepr::ScalarPair { a, b, .. }) => {
            let n = if is_i128(a) { 2 } else { 1 };
            vec![
                Piece { start: 0, end: n, wide: is_i128(a), block: is_i128(a), on_stack: None },
                Piece { start: n, end: parts.len(), wide: is_i128(b), block: is_i128(b), on_stack: None },
            ]
        }
        (PassMode::Cast { cast, .. }, _) => vec![whole(cast.prefix.is_empty() && cast.rest.unit.size.bytes() == 16)],
        (PassMode::Indirect { .. }, _) => {
            let words = (arg.layout.align.bytes() / 8).max(1) as u32;
            vec![Piece { on_stack: Some(words), ..whole(words >= 2) }]
        }
        _ => vec![whole(false)],
    }
}

/// The argument registers of AArch64, RISC-V, LoongArch or PowerPC a
/// signature has used so far, counted as the RYVEX backend of the target
/// gives them: each value takes the next register of its class, then 8 bytes
/// of the stack (on PowerPC, each value has a doubleword of the parameter
/// area, and the integer register of that doubleword or the next float
/// register).
///
/// The conventions of these targets ask for more in a few cases, where a
/// value must not start in the next free register or be cut between the
/// registers and the stack. Values without meaning (`pad`) are then passed
/// first, to move the argument where the convention wants it:
///
/// - AArch64: a 128-bit integer starts in a register of even number, or at
///   16 bytes on the stack; a structure in registers (two integers, or up
///   to four floats of a homogeneous aggregate) is whole in registers or
///   whole on the stack, and no later argument uses the registers it left.
///   On the stack, the floats of a structure of `f32` are 4 bytes apart:
///   its bytes then go as `f64`, 8 at a time;
/// - RISC-V and LoongArch (the same convention): a 128-bit integer whole on
///   the stack is at 16 bytes there, and among variable arguments it starts
///   in a register of even number;
/// - PowerPC: a structure aligned to 16 bytes starts at a doubleword of even
///   number. A structure of several `f32` takes 4 bytes for each in the
///   parameter area where RYVEX counts a doubleword: the parameters of such
///   a signature change places (`Signature::order`), so that each one the
///   convention finds by its doubleword has the right one, and the floats
///   keep their order. Its floats past the thirteen float registers go by
///   doublewords, as integers (a doubleword may hold the float of the last
///   register and the next one), and so do the floats of the later
///   arguments that find no float register. Among variable arguments such
///   a structure is the doublewords of its bytes, as integers, where
///   `va_arg` reads them.
struct Registers {
    arch: Arch,
    /// On PowerPC, the doublewords of the parameter area the convention
    /// has used.
    ints: u32,
    floats: u32,
    /// 8-byte words of the stack.
    stack: u32,
    /// PowerPC: a structure of several `f32` was passed, with floats in
    /// the float registers.
    packed_floats: bool,
    /// PowerPC: for each parameter so far, its doubleword of the parameter
    /// area, or none for a float in a float register.
    slots: Vec<Option<u32>>,
}

/// The float argument registers of PowerPC, f1 to f13.
const PPC_FLOAT_ARGS: u32 = 13;

impl Registers {
    fn take(&mut self, t: Type) {
        if self.arch == Arch::Ppc64le {
            if t.is_float() && self.floats < PPC_FLOAT_ARGS {
                self.floats += 1;
                self.slots.push(None);
            } else {
                self.slots.push(Some(self.ints));
            }
            self.ints += 1;
            return;
        }
        let riscv = matches!(self.arch, Arch::Riscv64 | Arch::Loongarch64);
        if t.is_float() && self.floats < 8 {
            self.floats += 1;
        } else if (!t.is_float() || riscv) && self.ints < 8 {
            // RISC-V and LoongArch pass the floats their float registers
            // cannot take in the integer registers left.
            self.ints += 1;
        } else {
            self.stack += 1;
        }
    }

    /// A value without meaning of type `t`, before part `at`.
    fn pad(&mut self, t: Type, at: usize, pad: &mut Vec<(usize, Type)>) {
        self.take(t);
        pad.push((at, t));
    }

    /// Places the parts of one argument; `variadic` for a variable
    /// argument.
    fn place(&mut self, pass: &mut ArgPass, pieces: &[Piece], variadic: bool) {
        let ArgPass::Parts { parts, cast, pad, conv } = pass else {
            if matches!(pass, ArgPass::Indirect) {
                self.take(Type::Ptr);
            }
            return;
        };
        for piece in pieces {
            let at = piece.start;
            let n = (piece.end - piece.start) as u32;
            let first = parts[at].0;
            let float = first.is_float();
            match self.arch {
                Arch::Aarch64 => {
                    if piece.wide && self.ints < 8 && self.ints % 2 == 1 {
                        self.pad(Type::I64, at, pad);
                    }
                    if piece.block && !float && self.ints + n > 8 {
                        while self.ints < 8 {
                            self.pad(Type::I64, at, pad);
                        }
                    }
                    if piece.block && float && self.floats + n > 8 {
                        while self.floats < 8 {
                            self.pad(Type::F64, at, pad);
                        }
                        if first == Type::F32 {
                            // Its bytes as `f64`, which only the stack
                            // takes now. A structure is the only piece of
                            // its argument.
                            let words = (4 * n).div_ceil(8);
                            *parts = (0..words).map(|i| (Type::F64, 8 * i)).collect();
                            self.stack += words;
                            return;
                        }
                    }
                    if piece.wide && self.ints == 8 && self.stack % 2 == 1 {
                        self.pad(Type::I64, at, pad);
                    }
                }
                Arch::Ppc64le => {
                    if variadic && float {
                        // `va_arg` reads the doubleword, not the float register.
                        *conv = Conv::FloatBits;
                    }
                    if piece.wide && *cast && self.ints % 2 == 1 {
                        self.pad(Type::I64, at, pad);
                    }
                    if *cast && n > 1 && first == Type::F32 {
                        if variadic {
                            // `va_arg` reads its bytes from the parameter
                            // area, two floats to a doubleword: they go as
                            // the integers of those doublewords (LLVM also
                            // puts the floats in float registers, where
                            // nothing reads them). A structure is the only
                            // piece of its argument.
                            let words = n.div_ceil(2);
                            *parts = (0..words).map(|j| (Type::I64, 8 * j)).collect();
                            *conv = Conv::None;
                            for _ in 0..words {
                                self.take(Type::I64);
                            }
                            return;
                        }
                        // Its floats take the float registers left, one
                        // each, and two to a doubleword of the parameter
                        // area. The doublewords that hold a float no
                        // register took go whole, as integers: in their
                        // integer register, or on the stack. They come
                        // first, so that the floats of the registers are
                        // the ones kept where both hold one. A structure is
                        // the only piece of its argument.
                        let in_registers = n.min(PPC_FLOAT_ARGS - self.floats);
                        let words = n.div_ceil(2);
                        let mut packed = vec![];
                        for j in in_registers / 2..words {
                            packed.push((Type::I64, 8 * j));
                            self.slots.push(Some(self.ints + j));
                        }
                        for i in 0..in_registers {
                            packed.push((Type::F32, 4 * i));
                            self.slots.push(None);
                        }
                        *parts = packed;
                        self.floats += in_registers;
                        self.ints += words;
                        self.packed_floats |= in_registers > 0;
                        return;
                    }
                    if self.packed_floats && float && !variadic && self.floats + n > PPC_FLOAT_ARGS {
                        // After such a structure the parameters change
                        // places: a float the float registers do not take
                        // goes as an integer, which only its doubleword
                        // takes.
                        if self.floats < PPC_FLOAT_ARGS || *conv != Conv::None {
                            let what =
                                "passing a float partly in the float registers after a structure of several `f32`";
                            *pass = ArgPass::Unsupported(what.into());
                            return;
                        }
                        *conv = Conv::FloatBits;
                    }
                }
                Arch::Riscv64 | Arch::Loongarch64 => {
                    if variadic {
                        if float {
                            *conv = Conv::FloatBits;
                        }
                        if piece.wide && self.ints < 8 && self.ints % 2 == 1 {
                            self.pad(Type::I64, at, pad);
                        }
                    }
                    if piece.wide && self.ints == 8 && self.stack % 2 == 1 {
                        self.pad(Type::I64, at, pad);
                    }
                }
                _ => {}
            }
            for &(t, _) in &parts[piece.start..piece.end] {
                self.take(passed_type(t, *conv));
            }
        }
    }

    /// PowerPC, after a structure of several `f32`: the order of the
    /// parameters that gives each one with a doubleword that doubleword as
    /// the RYVEX backend counts them, one a parameter. The floats of the
    /// float registers fill the places between, in their order, and those
    /// left come last: their place does not matter. None if no order does.
    fn order(&self) -> Option<Vec<usize>> {
        let mut floats = (0..self.slots.len()).filter(|&i| self.slots[i].is_none());
        let mut order = vec![];
        for (i, slot) in self.slots.iter().enumerate() {
            let Some(doubleword) = *slot else { continue };
            while (order.len() as u32) < doubleword {
                order.push(floats.next()?);
            }
            order.push(i);
        }
        order.extend(floats);
        Some(order)
    }
}

/// Where the System V convention of x86-64 puts a parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loc {
    /// The next register of its class.
    Reg,
    /// A value without meaning that takes an integer register no argument
    /// uses, so that the next integers go on the stack.
    Fill,
    /// An 8-byte word of the stack.
    Stack(u32),
}

/// The argument registers and stack words of x86-64 (System V) a signature
/// has used so far. The RYVEX backend gives each value the next register of
/// its class (six integer, eight float), then the next 8 bytes of the stack,
/// as the convention does for scalars; two kinds of argument go elsewhere:
///
/// - a structure the convention passes in memory (larger than 16 bytes,
///   or without enough registers left for all its eightbytes) is copied on
///   the stack, at its alignment, while the next arguments keep taking the
///   registers left;
/// - a 128-bit integer takes two registers, or goes whole on the stack at
///   16 bytes when only one is left, which the next arguments may take.
///
/// The parameters then change places (`Signature::order`): first those in
/// registers, then values that fill the integer registers left, then the
/// words of the stack in their order (with values without meaning where an
/// alignment leaves a gap).
struct SysV {
    ints: u32,
    floats: u32,
    stack: u32,
    /// For each argument, where its values go, in the order they are
    /// passed.
    locs: Vec<Vec<Loc>>,
    /// The first argument put on the stack while integer registers were
    /// left.
    early: Option<usize>,
}

impl SysV {
    fn take(&mut self, t: Type) -> Loc {
        if t.is_float() && self.floats < 8 {
            self.floats += 1;
            Loc::Reg
        } else if !t.is_float() && self.ints < 6 {
            self.ints += 1;
            Loc::Reg
        } else {
            self.stack += 1;
            Loc::Stack(self.stack - 1)
        }
    }

    fn place(&mut self, pass: &mut ArgPass, pieces: &[Piece]) {
        let ArgPass::Parts { parts, pad, .. } = pass else {
            let locs = if matches!(pass, ArgPass::Indirect) { vec![self.take(Type::Ptr)] } else { vec![] };
            self.locs.push(locs);
            return;
        };
        let mut part_locs = vec![Loc::Reg; parts.len()];
        let mut pad_locs = vec![];
        for piece in pieces {
            let whole_on_stack = piece.on_stack.is_some() || (piece.wide && piece.block && self.ints + 2 > 6);
            if !whole_on_stack {
                for i in piece.start..piece.end {
                    part_locs[i] = self.take(parts[i].0);
                }
                continue;
            }
            let align = piece.on_stack.unwrap_or(2);
            while !self.stack.is_multiple_of(align) {
                pad.push((piece.start, Type::I64));
                pad_locs.push(Loc::Stack(self.stack));
                self.stack += 1;
            }
            for loc in &mut part_locs[piece.start..piece.end] {
                *loc = Loc::Stack(self.stack);
                self.stack += 1;
            }
            if self.ints < 6 && self.early.is_none() {
                self.early = Some(self.locs.len());
            }
        }
        let locs = slots(parts, pad)
            .into_iter()
            .map(|s| match s {
                Slot::Part(i) => part_locs[i],
                Slot::Pad(j) => pad_locs[j],
            })
            .collect();
        self.locs.push(locs);
    }

    /// Fills the integer registers left, if a value went on the stack
    /// before they were all taken: those values are given with the first
    /// argument that did. Then the order of the parameters, if not theirs.
    fn finish(mut self, args: &mut [ArgPass], first: Vec<Loc>) -> Vec<usize> {
        if let Some(k) = self.early
            && self.ints < 6
        {
            let ArgPass::Parts { pad, .. } = &mut args[k] else { unreachable!() };
            for _ in self.ints..6 {
                pad.insert(0, (0, Type::I64));
                self.locs[k].insert(0, Loc::Fill);
            }
        }
        let locs: Vec<Loc> = first.into_iter().chain(self.locs.into_iter().flatten()).collect();
        let rank = |l: Loc| match l {
            Loc::Reg => (0, 0),
            Loc::Fill => (1, 0),
            Loc::Stack(w) => (2, w),
        };
        let mut order: Vec<usize> = (0..locs.len()).collect();
        // Stable: the registers keep the order of the arguments.
        order.sort_by_key(|&i| rank(locs[i]));
        if order.iter().enumerate().all(|(k, &i)| k == i) {
            return vec![];
        }
        order
    }
}

/// RISC-V and LoongArch: whether an `i8` or `i16` travels with its sign
/// extended to the whole register, as the callee is told it does.
fn sign_extended<'tcx>(arg: &ArgAbi<'tcx, Ty<'tcx>>, pass: &ArgPass) -> bool {
    let PassMode::Direct(attrs) = &arg.mode else { return false };
    let narrow = matches!(pass, ArgPass::Parts { parts, .. } if matches!(parts[..], [(Type::I8 | Type::I16, 0)]));
    narrow && attrs.arg_ext.is_some_and(|e| e.is_signed)
}

/// How the integers of an argument or result narrower than a register
/// travel on an architecture, if not as they are.
fn widening<'tcx>(arch: Arch, arg: &ArgAbi<'tcx, Ty<'tcx>>, pass: &ArgPass) -> Option<Conv> {
    match arch {
        Arch::Riscv64 | Arch::Loongarch64 => sign_extended(arg, pass).then_some(Conv::Sext),
        Arch::Ppc64le | Arch::X86_64 => {
            let ArgPass::Parts { parts, .. } = pass else { return None };
            if !parts.iter().any(|p| is_narrow(p.0)) {
                return None;
            }
            let ext = match &arg.mode {
                PassMode::Direct(attrs) => attrs.arg_ext,
                _ => None,
            };
            // x86-64: what rustc asks the caller to extend (to 32 bits,
            // as C compilers have long assumed), and nothing else.
            if arch == Arch::X86_64 && (ext.is_none() || !matches!(parts[..], [(Type::I8 | Type::I16, 0)])) {
                return None;
            }
            Some(if ext.is_some_and(|e| e.is_signed) { Conv::Sext } else { Conv::Zext })
        }
        _ => None,
    }
}

/// The RYVEX signature of a function with this ABI.
pub struct Signature {
    pub ret: ArgPass,
    pub args: Vec<ArgPass>,
    pub params: Vec<Type>,
    /// Those whose memory the function reaches by no other way, as rustc
    /// says of `&mut T`, of `&T` without interior mutability, of `Box<T>`
    /// and of the copies made for it ([`ryvex_ir::Function::noalias`]).
    pub noalias: Vec<u32>,
    /// The pointers among them that are never null.
    pub nonnull: Vec<u32>,
    pub ret_type: Option<Type>,
    pub extra_rets: Vec<Type>,
    /// The result is written through a pointer, the first parameter, which
    /// has a register of its own on AArch64 (the `sret` flag of the IR).
    pub sret: bool,
    /// x86-64: a result written through a pointer gives the pointer back,
    /// in rax, as System V wants.
    pub returns_pointer: bool,
    /// If not empty, the parameters are not in the order of the arguments:
    /// parameter `k` is number `order[k]` of that order. On PowerPC, for a
    /// structure of several `f32` (see `Registers`); on x86-64, for values
    /// on the stack before the registers are all taken (see `SysV`).
    pub order: Vec<usize>,
    /// x86-64: that of Windows, for `extern "win64"` and `extern "efiapi"`.
    pub conv: ryvex_ir::Conv,
    /// Whether the function has variable arguments.
    pub variadic: bool,
}

/// The convention of the IR for one of rustc, or why there is none. Both
/// sides of the calls in the conventions of Rust are of this backend.
fn convention(conv: CanonAbi) -> Result<ryvex_ir::Conv, String> {
    match conv {
        CanonAbi::X86(X86Call::Win64) => Ok(ryvex_ir::Conv::Win64),
        CanonAbi::C | CanonAbi::Custom | CanonAbi::X86(X86Call::SysV64) | CanonAbi::Interrupt(_) => {
            Ok(ryvex_ir::Conv::C)
        }
        _ if conv.is_rustic_abi() => Ok(ryvex_ir::Conv::C),
        _ => Err(format!("the convention {conv}")),
    }
}

impl Signature {
    pub fn new<'tcx>(fn_abi: &FnAbi<'tcx, Ty<'tcx>>, tcx: TyCtxt<'tcx>) -> Signature {
        let arch = target_arch(tcx);
        let mut ret = arg_pass(&fn_abi.ret, arch, &tcx);
        let mut args: Vec<ArgPass> = fn_abi.args.iter().map(|a| arg_pass(a, arch, &tcx)).collect();
        if fn_abi.conv == CanonAbi::Interrupt(InterruptKind::X86) {
            // The address of what the processor pushed (see `driver`).
            args[0] = ArgPass::Indirect;
        }
        let conv = convention(fn_abi.conv).unwrap_or_else(|what| {
            ret = ArgPass::Unsupported(what);
            ryvex_ir::Conv::C
        });
        let windows = conv == ryvex_ir::Conv::Win64;
        if windows && fn_abi.c_variadic {
            ret = ArgPass::Unsupported("variable arguments in the convention of Windows".into());
        }
        let indirect = matches!(ret, ArgPass::Indirect);
        let mut order = vec![];
        // x86-64 asks nothing of the results.
        if arch != Arch::X86_64
            && let Some(wider) = widening(arch, &fn_abi.ret, &ret)
        {
            let ArgPass::Parts { conv, .. } = &mut ret else { unreachable!() };
            *conv = wider;
        }
        for (pass, abi) in args.iter_mut().zip(&fn_abi.args) {
            if let Some(wider) = widening(arch, abi, pass) {
                let ArgPass::Parts { conv, .. } = pass else { unreachable!() };
                *conv = wider;
            }
        }
        let pieces: Vec<Vec<Piece>> = args.iter().zip(&fn_abi.args).map(|(p, a)| pieces(a, p)).collect();
        if windows {
            // Each argument is one value, which its rank gives a register.
        } else if arch == Arch::X86_64 {
            let mut regs = SysV { ints: indirect as u32, floats: 0, stack: 0, locs: vec![], early: None };
            for (pass, pieces) in args.iter_mut().zip(&pieces) {
                regs.place(pass, pieces);
            }
            let first = if indirect { vec![Loc::Reg] } else { vec![] };
            order = regs.finish(&mut args, first);
        } else {
            let mut regs = Registers { arch, ints: 0, floats: 0, stack: 0, packed_floats: false, slots: vec![] };
            if indirect && arch != Arch::Aarch64 {
                regs.take(Type::Ptr);
            }
            for (i, (pass, pieces)) in args.iter_mut().zip(&pieces).enumerate() {
                let variadic = fn_abi.c_variadic && i >= fn_abi.fixed_count as usize;
                regs.place(pass, pieces, variadic);
            }
            let supported = !args.iter().any(|a| matches!(a, ArgPass::Unsupported(_)));
            if regs.packed_floats && supported {
                match regs.order() {
                    Some(o) if o.iter().enumerate().all(|(k, &i)| k == i) => {}
                    Some(o) => order = o,
                    None => args[0] = ArgPass::Unsupported("these arguments after a structure of several `f32`".into()),
                }
            }
        }
        let mut params = vec![];
        let mut facts = vec![];
        if indirect {
            params.push(Type::Ptr);
            facts.push(match &fn_abi.ret.mode {
                PassMode::Indirect { attrs, .. } => said(attrs),
                _ => [false; 2],
            });
        }
        for (a, abi) in args.iter().zip(&fn_abi.args) {
            let types = a.types();
            match (&abi.mode, a) {
                (PassMode::Direct(attrs) | PassMode::Indirect { attrs, .. }, _) if types == [Type::Ptr] => {
                    facts.push(said(attrs));
                }
                (PassMode::Pair(first, second), ArgPass::Parts { parts, pad, .. })
                    if parts.len() == 2 && pad.is_empty() =>
                {
                    facts.extend([said(first), said(second)]);
                }
                _ => facts.extend(types.iter().map(|_| [false; 2])),
            }
            params.extend(types);
        }
        if !order.is_empty() {
            params = order.iter().map(|&i| params[i]).collect();
            facts = order.iter().map(|&i| facts[i]).collect();
        }
        let of = |fact: usize| {
            let is_one = |&k: &u32| facts[k as usize][fact] && params[k as usize] == Type::Ptr;
            (0..params.len() as u32).filter(is_one).collect()
        };
        let (noalias, nonnull) = (of(0), of(1));
        let returns_pointer = indirect && arch == Arch::X86_64;
        let (ret_type, extra_rets) = match &ret {
            ArgPass::Parts { .. } => {
                let types = ret.types();
                (Some(types[0]), types[1..].to_vec())
            }
            _ if returns_pointer => (Some(Type::Ptr), vec![]),
            _ => (None, vec![]),
        };
        Signature {
            ret,
            args,
            params,
            noalias,
            nonnull,
            ret_type,
            extra_rets,
            sret: indirect && arch != Arch::X86_64,
            returns_pointer,
            order,
            conv,
            variadic: fn_abi.c_variadic,
        }
    }

    /// The values of a call, given in the order of the arguments, in the
    /// order of the parameters.
    pub fn ordered(&self, values: Vec<Value>) -> Vec<Value> {
        if self.order.is_empty() {
            return values;
        }
        self.order.iter().map(|&i| values[i]).collect()
    }

    /// The parameters of a function in the order of the arguments.
    pub fn arguments(&self, params: Vec<Value>) -> Vec<Value> {
        let mut values = params.clone();
        for (&i, p) in self.order.iter().zip(params) {
            values[i] = p;
        }
        values
    }

    /// The first unsupported mode of the signature, if any.
    pub fn unsupported(&self) -> Option<&str> {
        std::iter::once(&self.ret).chain(&self.args).find_map(|a| match a {
            ArgPass::Unsupported(s) => Some(s.as_str()),
            _ => None,
        })
    }
}

/// The bytes a `PassMode::Cast` reads or writes: at least the size of the
/// value, rounded to 8.
pub fn scratch_size(layout_size: u64, parts: &[(Type, u32)]) -> u64 {
    let end = parts.iter().map(|&(t, o)| o as u64 + t.bytes() as u64).max().unwrap_or(0);
    end.max(layout_size).next_multiple_of(8).max(8)
}
