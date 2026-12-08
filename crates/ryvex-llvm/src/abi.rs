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

use crate::Error;
use crate::layout::{Layout, Leaf};
use crate::llvm::{ParamAttrs, Ty};
use ryvex_codegen::Arch;
use ryvex_ir::Type;

/// Words of stack arguments a variadic function copies into its `va_list`:
/// the variadic arguments passed on the stack, at most.
pub const VA_STACK_WORDS: usize = 16;

/// Registers of arguments: (integers, floats).
pub fn arg_regs(arch: Arch) -> (usize, usize) {
    match arch {
        Arch::X86_64 => (6, 8),
        _ => (8, 8),
    }
}

/// How an LLVM parameter (or argument) is passed.
#[derive(Clone, Debug, PartialEq)]
pub enum Pass {
    /// Each scalar of the value in a parameter of its own.
    Leaves(Vec<Leaf>),
    /// A narrow integer (`signext` or `zeroext`) widened to an `i32`.
    Widened { signed: bool, bits: u32 },
    /// `byval(T)`: the `size` bytes behind the pointer, as words of the stack.
    ByVal { size: u64 },
    /// A variadic float passed in an integer register (RISC-V).
    FloatAsInt(Type),
}

/// A parameter of the RYVEX signature, before placement.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Piece {
    pub ty: Type,
    /// Whether it must go to the stack (a word of a `byval` value).
    pub stack: bool,
}

impl Pass {
    pub fn pieces(&self) -> Vec<Piece> {
        match self {
            Pass::Leaves(l) => l.iter().map(|l| Piece { ty: l.ty, stack: false }).collect(),
            Pass::Widened { .. } => vec![Piece { ty: Type::I32, stack: false }],
            Pass::ByVal { size } => vec![Piece { ty: Type::I64, stack: true }; size.div_ceil(8) as usize],
            Pass::FloatAsInt(_) => vec![Piece { ty: Type::I64, stack: false }],
        }
    }
}

/// How a parameter or an argument of type `ty` is passed.
pub fn pass(lay: &Layout, ty: &Ty, attrs: &ParamAttrs, variadic: bool) -> Result<Pass, Error> {
    if let Some(a) = &attrs.unsupported {
        return Err(Error::new(0, format!("parameters `{a}` are not supported")));
    }
    if let Some(t) = &attrs.byval {
        return Ok(Pass::ByVal { size: lay.size(t)? });
    }
    let ty = lay.resolve(ty)?;
    if let Ty::Int(b) = ty
        && *b < 32
        && (attrs.signext || attrs.zeroext)
    {
        return Ok(Pass::Widened { signed: attrs.signext, bits: *b });
    }
    let leaves = lay.leaves(ty)?;
    if variadic && lay.arch == Arch::Riscv64 && leaves.len() == 1 && leaves[0].ty.is_float() {
        return Ok(Pass::FloatAsInt(leaves[0].ty));
    }
    Ok(Pass::Leaves(leaves))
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
    /// For a variadic function: the words of the stack after the fixed
    /// parameters.
    pub va_words: Vec<usize>,
}

/// Places pieces; `variadic` reserves every register and [`VA_STACK_WORDS`]
/// words of the stack for the variadic arguments of a definition. With
/// `sret`, the first piece is the address of the result, which takes no
/// argument register (AArch64 passes it in x8): it stays first.
pub fn place(arch: Arch, pieces: &[Piece], variadic: bool, sret: bool) -> Placed {
    if sret {
        let mut p = place(arch, &pieces[1..], variadic, false);
        p.types.insert(0, pieces[0].ty);
        p.order = std::iter::once(0).chain(p.order.iter().map(|i| i + 1)).collect();
        p.pads.iter_mut().for_each(|(i, _)| *i += 1);
        for v in [&mut p.int_regs, &mut p.float_regs, &mut p.va_words] {
            v.iter_mut().for_each(|i| *i += 1);
        }
        return p;
    }
    if !variadic && pieces.iter().all(|p| !p.stack) {
        return Placed {
            types: pieces.iter().map(|p| p.ty).collect(),
            order: (0..pieces.len()).collect(),
            ..Placed::default()
        };
    }
    let (ni_max, nf_max) = arg_regs(arch);
    let (mut ni, mut nf) = (0, 0);
    let in_reg: Vec<bool> = pieces
        .iter()
        .map(|p| {
            if p.stack {
                false
            } else if p.ty.is_float() && nf < nf_max {
                nf += 1;
                true
            } else if (!p.ty.is_float() || arch == Arch::Riscv64) && ni < ni_max {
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
    for _ in nf..nf_max {
        placed.pads.push((placed.types.len(), Type::F64));
        placed.types.push(Type::F64);
    }
    for (i, p) in pieces.iter().enumerate().filter(|(i, _)| !in_reg[*i]) {
        placed.order[i] = placed.types.len();
        placed.types.push(p.ty);
    }
    if variadic {
        for _ in 0..VA_STACK_WORDS {
            placed.va_words.push(placed.types.len());
            placed.types.push(Type::I64);
        }
        // The registers, as the backend's convention assigns them.
        for (i, t) in placed.types.iter().enumerate() {
            if t.is_float() && placed.float_regs.len() < nf_max {
                placed.float_regs.push(i);
            } else if (!t.is_float() || arch == Arch::Riscv64) && placed.int_regs.len() < ni_max {
                placed.int_regs.push(i);
            }
        }
    }
    placed
}

/// The results of a function returning `ty`: the first, then the others.
pub fn results(lay: &Layout, ty: &Ty) -> Result<(Option<Type>, Vec<Type>), Error> {
    if *ty == Ty::Void {
        return Ok((None, vec![]));
    }
    let leaves = lay.leaves(ty)?;
    let ints = leaves.iter().filter(|l| !l.ty.is_float()).count();
    let floats = leaves.len() - ints;
    let max = if lay.arch == Arch::X86_64 { 2 } else { 8 };
    if ints > max || floats > max {
        return Err(Error::new(0, "a result of more scalars than result registers".to_string()));
    }
    let mut types = leaves.iter().map(|l| l.ty);
    let first = types.next();
    Ok((first, types.collect()))
}
