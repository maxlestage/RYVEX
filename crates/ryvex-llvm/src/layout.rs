//! Sizes, alignments and offsets of LLVM types, as the data layouts of the
//! targets give them (pointers of 64 bits, or of 32 bits on i686, RISC-V 32
//! and ARMv7; either byte order), and the scalar elements (leaves) RYVEX
//! keeps of each type.
//!
//! On the targets of 32 bits a `ptr` takes 4 bytes, and the alignment of
//! `i64` and `double` is the one the data layout gives: 4 bytes on i686
//! (`f64:32:64`, and `i64` without a specification, which LLVM aligns on 4
//! bytes then), 8 on RISC-V 32 and ARMv7 (`i64:64`).

use crate::Error;
use crate::abi::Abi;
use crate::llvm::Ty;
use ryvex_codegen::{Arch, Target};
use ryvex_ir::{ByteOrder, Type};
use std::collections::HashMap;

/// The most leaves an aggregate kept in registers may have.
pub const MAX_LEAVES: usize = 4096;

/// A scalar element of a value: its RYVEX type, its width in bits for an
/// integer (1 for `i1`, 24 for `i24`; 0 for floats and pointers), and where it
/// lies in the memory of the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leaf {
    pub ty: Type,
    pub bits: u32,
    pub offset: u64,
}

pub struct Layout<'m> {
    pub types: &'m HashMap<String, Ty>,
    pub arch: Arch,
    /// The calling convention the front-end lowered the module for.
    pub abi: Abi,
    /// The order of the bytes of a value in memory.
    pub order: ByteOrder,
    /// The alignment of `i128`: 16 since LLVM 18 (`i128:128`), 8 before.
    i128_align: u64,
    /// The alignment of a vector of 128 bits, 8 on s390x and ARM (`v128:64`).
    vector_align: u64,
    /// The size and alignment of a `ptr`: 8, or 4 on the targets of 32 bits.
    pub ptr_bytes: u64,
    /// The alignment of the integers of 33 to 64 bits, and of `double`.
    i64_align: u64,
    f64_align: u64,
    /// Whether `x86_fp80` is computed with the functions of
    /// [`ryvex_codegen::x87`]: on x86-64 and i686, for Linux and FreeBSD.
    x87: bool,
}

/// The RYVEX integer that holds an integer of `bits` bits.
pub fn container(bits: u32) -> Type {
    match bits {
        0..=8 => Type::I8,
        9..=16 => Type::I16,
        17..=32 => Type::I32,
        _ => Type::I64,
    }
}

/// How many types may be one in the other, the names of structures and
/// their bodies counted apart.
const MAX_HELD: u32 = 1024;

/// How many types there are from `ty` to the furthest it holds, itself at
/// `above` from the outermost: what reads them goes down as deep. Refused
/// beyond [`MAX_HELD`], and so is a structure that holds itself.
fn depth<'m>(
    types: &'m HashMap<String, Ty>,
    known: &mut HashMap<&'m str, u32>,
    ty: &'m Ty,
    above: u32,
) -> Result<u32, Error> {
    let below = match ty {
        _ if above > MAX_HELD => MAX_HELD,
        Ty::Array(_, e) | Ty::Vector(_, e) => depth(types, known, e, above + 1)?,
        Ty::Struct(fields, _) => {
            let mut most = 0;
            for f in fields {
                most = most.max(depth(types, known, f, above + 1)?);
            }
            most
        }
        Ty::Named(n) => match (known.get(n.as_str()), types.get(n)) {
            (Some(&d), _) => d,
            (None, Some(body)) => {
                let d = depth(types, known, body, above + 1)?;
                known.insert(n, d);
                d
            }
            (None, None) => 0,
        },
        _ => 0,
    };
    if above + below >= MAX_HELD {
        return Err(Error::new(0, "types nested too deep, or structures that hold themselves"));
    }
    Ok(below + 1)
}

impl<'m> Layout<'m> {
    pub fn new(types: &'m HashMap<String, Ty>, target: Target, datalayout: Option<&str>) -> Result<Layout<'m>, Error> {
        let arch = target.arch;
        let Some(abi) = Abi::of(target) else {
            return Err(Error::new(0, format!("importing LLVM IR for {} is not supported", target.name())));
        };
        let order = arch.byte_order();
        let mut i128_align = 16;
        let mut vector_align = 16;
        // A `ptr` of the IR keeps 8 bytes in the memory of WebAssembly, that
        // of LLVM has 4 (see `crate::wasm`).
        let ptr_bytes = if arch == Arch::Wasm32 { 4 } else { arch.pointer_bits() as u64 / 8 };
        // What LLVM takes without a specification: `i64:32:64` on the
        // targets of 32 bits, whose data layouts but i686's say `i64:64`.
        let narrow = arch == Arch::I686;
        let mut i64_align = if narrow { 4 } else { 8 };
        let mut f64_align = i64_align;
        if let Some(dl) = datalayout {
            if ptr_bytes == 4 && !dl.contains("i64:") {
                i64_align = 4;
            }
            for spec in dl.split('-') {
                if (spec == "E") != (order == ByteOrder::Big) && (spec == "E" || spec == "e") {
                    let (theirs, ours) = if spec == "E" { ("big", "little") } else { ("little", "big") };
                    return Err(Error::new(
                        0,
                        format!("the module has a {theirs}-endian data layout: {} is {ours}-endian", arch.name()),
                    ));
                }
                if let Some(rest) = spec.strip_prefix("v128:") {
                    vector_align = rest.split(':').next().and_then(|a| a.parse::<u64>().ok()).map_or(16, |a| a / 8);
                }
                if let Some(rest) = spec.strip_prefix("p:") {
                    let size = rest.split(':').next().unwrap_or("64");
                    if size != (8 * ptr_bytes).to_string() {
                        return Err(Error::new(
                            0,
                            format!("pointers of {size} bits: those of {} have {}", arch.name(), 8 * ptr_bytes),
                        ));
                    }
                }
                let abi_align = |rest: &str| rest.split(':').next().and_then(|a| a.parse::<u64>().ok()).map(|a| a / 8);
                if let Some(a) = spec.strip_prefix("i64:").and_then(abi_align) {
                    i64_align = a.max(1);
                }
                if let Some(a) = spec.strip_prefix("f64:").and_then(abi_align) {
                    f64_align = a.max(1);
                }
                if let Some(rest) = spec.strip_prefix("i128:") {
                    i128_align = rest.split(':').next().and_then(|a| a.parse::<u64>().ok()).map_or(16, |a| a / 8);
                }
            }
            if !dl.contains("i128:") {
                i128_align = 8;
            }
        }
        let mut depths = HashMap::new();
        types.values().try_for_each(|ty| depth(types, &mut depths, ty, 0).map(|_| ()))?;
        let x87 = matches!(arch, Arch::X86_64 | Arch::I686) && target.os.elf() && !target.is_android();
        Ok(Layout { types, arch, abi, order, i128_align, vector_align, ptr_bytes, i64_align, f64_align, x87 })
    }

    /// The type itself, or the body of a named structure.
    pub fn resolve<'a>(&'a self, ty: &'a Ty) -> Result<&'a Ty, Error> {
        let mut t = ty;
        for _ in 0..64 {
            match t {
                Ty::Named(n) => {
                    t = self.types.get(n).ok_or_else(|| Error::new(0, format!("unknown type %{n}")))?;
                }
                _ => return Ok(t),
            }
        }
        Err(Error::new(0, "named types that refer to each other"))
    }

    /// Whether the type is a float of 16 bits, or holds one.
    pub fn has_halves(&self, ty: &Ty) -> Result<bool, Error> {
        Ok(match self.resolve(ty)? {
            Ty::Half | Ty::BFloat => true,
            Ty::Array(_, e) | Ty::Vector(_, e) => self.has_halves(e)?,
            Ty::Struct(fields, _) => {
                for f in fields {
                    if self.has_halves(f)? {
                        return Ok(true);
                    }
                }
                false
            }
            _ => false,
        })
    }

    pub fn align(&self, ty: &Ty) -> Result<u64, Error> {
        Ok(match self.resolve(ty)? {
            Ty::Int(b) => match b {
                0..=8 => 1,
                9..=16 => 2,
                17..=32 => 4,
                33..=64 => self.i64_align,
                _ => self.i128_align,
            },
            Ty::Half | Ty::BFloat => 2,
            Ty::Float => 4,
            Ty::Double => self.f64_align,
            Ty::Ptr => self.ptr_bytes,
            // `f80:128`, or `f80:32` on i686.
            Ty::X86Fp80 if self.arch == Arch::I686 => 4,
            Ty::X86Fp80 | Ty::Fp128 | Ty::PpcFp128 => 16,
            Ty::Array(_, e) => self.align(e)?,
            // Of 128 bits, what the module says; of others, their own size.
            Ty::Vector(n, e) => match self.vector_bytes(*n, e)? {
                16 if self.vector_align != 0 => self.vector_align,
                bytes => bytes.next_power_of_two(),
            },
            Ty::Struct(fields, packed) => {
                if *packed {
                    1
                } else {
                    fields.iter().map(|f| self.align(f)).collect::<Result<Vec<_>, _>>()?.into_iter().max().unwrap_or(1)
                }
            }
            t => return Err(Error::new(0, format!("{} has no size", show(t)))),
        })
    }

    /// The size a value of the type takes in memory, padding included.
    pub fn size(&self, ty: &Ty) -> Result<u64, Error> {
        Ok(match self.resolve(ty)? {
            Ty::Int(b) => (*b as u64).div_ceil(8).next_multiple_of(self.align(ty)?),
            Ty::Array(n, e) => n * self.size(e)?,
            Ty::Vector(n, e) => self.vector_bytes(*n, e)?.next_multiple_of(self.align(ty)?),
            Ty::Struct(fields, packed) => self.offsets(fields, *packed)?.1,
            Ty::Double => 8,
            Ty::X86Fp80 => 10u64.next_multiple_of(self.align(ty)?),
            _ => self.align(ty)?,
        })
    }

    /// The bytes of the elements of a vector, which has no padding between
    /// them: `<8 x i1>` is one byte, `<4 x i24>` 12.
    fn vector_bytes(&self, n: u64, e: &Ty) -> Result<u64, Error> {
        Ok(match self.resolve(e)? {
            Ty::Int(b) => (n * u64::from(*b)).div_ceil(8),
            _ => n * self.size(e)?,
        })
    }

    /// Refuses the values in memory whose bits RYVEX does not place: those
    /// with a vector of integers that are not of 1,
    /// 8, 16, 32, 64 or 128 bits.
    pub fn in_memory(&self, ty: &Ty) -> Result<(), Error> {
        if self.vector_of_bits(ty)?.is_some() {
            return Ok(());
        }
        match self.resolve(ty)? {
            Ty::Vector(_, e) => match self.resolve(e)? {
                Ty::Int(8 | 16 | 32 | 64 | 128) => Ok(()),
                Ty::Int(b) => Err(Error::new(0, format!("vectors of i{b} in memory are not supported"))),
                _ => Ok(()),
            },
            Ty::Array(_, e) => self.in_memory(e),
            Ty::Struct(fields, _) => fields.iter().try_for_each(|f| self.in_memory(f)),
            _ => Ok(()),
        }
    }

    /// The number of elements of a vector of `i1`: in memory
    /// it is the integer of as many bits, which a `bitcast` gives, and not
    /// one byte for each of its leaves.
    pub fn vector_of_bits(&self, ty: &Ty) -> Result<Option<u32>, Error> {
        Ok(match self.resolve(ty)? {
            Ty::Vector(n, e) if (1..=MAX_LEAVES as u64).contains(n) && *self.resolve(e)? == Ty::Int(1) => {
                Some(*n as u32)
            }
            _ => None,
        })
    }

    /// Whether a value of the type holds such a vector: its leaves are then
    /// not where [`Self::leaves`] says.
    pub fn has_vector_of_bits(&self, ty: &Ty) -> Result<bool, Error> {
        Ok(match self.resolve(ty)? {
            Ty::Vector(..) => self.vector_of_bits(ty)?.is_some(),
            Ty::Array(_, e) => self.has_vector_of_bits(e)?,
            Ty::Struct(fields, _) => {
                for f in fields {
                    if self.has_vector_of_bits(f)? {
                        return Ok(true);
                    }
                }
                false
            }
            _ => false,
        })
    }

    /// The bytes a store of the type writes: the size without the padding of
    /// an integer of an odd width, or of an `x86_fp80`.
    pub fn store_size(&self, ty: &Ty) -> Result<u64, Error> {
        match self.resolve(ty)? {
            Ty::Int(b) => Ok((*b as u64).div_ceil(8)),
            Ty::X86Fp80 => Ok(10),
            _ => self.size(ty),
        }
    }

    /// The offsets of the fields of a structure, and its size.
    pub fn offsets(&self, fields: &[Ty], packed: bool) -> Result<(Vec<u64>, u64), Error> {
        let mut off = 0u64;
        let mut align = 1u64;
        let mut offsets = vec![];
        for f in fields {
            let a = if packed { 1 } else { self.align(f)? };
            align = align.max(a);
            off = off.next_multiple_of(a);
            offsets.push(off);
            off += self.size(f)?;
        }
        Ok((offsets, off.next_multiple_of(align)))
    }

    /// The offset of field `i` of a structure, or of element `i` of an array or
    /// a vector, and the type there.
    pub fn element(&self, ty: &Ty, i: u64) -> Result<(u64, Ty), Error> {
        match self.resolve(ty)? {
            Ty::Struct(fields, packed) => {
                let (offsets, _) = self.offsets(fields, *packed)?;
                match fields.get(i as usize) {
                    Some(f) => Ok((offsets[i as usize], f.clone())),
                    None => Err(Error::new(0, format!("no field {i} in {}", show(ty)))),
                }
            }
            Ty::Array(_, e) | Ty::Vector(_, e) => Ok((i * self.size(e)?, (**e).clone())),
            t => Err(Error::new(0, format!("{} has no elements", show(t)))),
        }
    }

    /// The scalar elements of a value of the type, in order.
    pub fn leaves(&self, ty: &Ty) -> Result<Vec<Leaf>, Error> {
        let mut out = vec![];
        self.add_leaves(ty, 0, false, &mut out)?;
        Ok(out)
    }

    /// The leaves of a value that crosses a call: those of [`Layout::leaves`],
    /// but a `half` alone or in an aggregate, which travels in the low half
    /// of the register of a `float`, is an `f32` of 16 bits
    /// ([`crate::half`]). In a vector it stays what it is in memory. An error
    /// where RYVEX does not know the register: clang has no `_Float16` there,
    /// or not in that half; or a vector that does not fill a register, or
    /// more than one, which LLVM cuts in its own way for each target.
    pub fn crossing(&self, ty: &Ty) -> Result<Vec<Leaf>, Error> {
        use crate::abi::Abi;
        if matches!(self.abi, Abi::Elfv2 | Abi::N64 | Abi::V9 | Abi::S390x | Abi::Wasm) && self.floated(ty)?.is_some() {
            return Err(Error::new(
                0,
                format!("a value of type {} in a call is not supported on this target", show(ty)),
            ));
        }
        let mut out = vec![];
        self.add_leaves(ty, 0, true, &mut out)?;
        Ok(out)
    }

    /// The type with a `float` for each `half` in it, `None` when it has
    /// none: the leaves of both correspond one to one.
    pub fn floated(&self, ty: &Ty) -> Result<Option<Ty>, Error> {
        let of = |e: &Ty| Ok::<_, Error>(self.floated(e)?.map(Box::new));
        Ok(match self.resolve(ty)? {
            Ty::Half => Some(Ty::Float),
            Ty::Array(n, e) => of(e)?.map(|e| Ty::Array(*n, e)),
            Ty::Vector(n, e) => of(e)?.map(|e| Ty::Vector(*n, e)),
            Ty::Struct(fields, packed) => {
                let of: Vec<Option<Ty>> = fields.iter().map(|f| self.floated(f)).collect::<Result<_, _>>()?;
                let any = of.iter().any(|f| f.is_some());
                let of = of.into_iter().zip(fields).map(|(f, was)| f.unwrap_or_else(|| was.clone())).collect();
                any.then_some(Ty::Struct(of, *packed))
            }
            _ => None,
        })
    }

    /// The order in which the leaves of a value cross a call: that of their
    /// addresses, which on a big-endian target puts the high word of an
    /// `i128` before the low one. For each place, the index of its leaf.
    pub fn wire(&self, leaves: &[Leaf]) -> Vec<usize> {
        let mut order: Vec<usize> = (0..leaves.len()).collect();
        if self.order == ByteOrder::Big {
            order.sort_by_key(|&i| leaves[i].offset);
        }
        order
    }

    fn add_leaves(&self, ty: &Ty, base: u64, call: bool, out: &mut Vec<Leaf>) -> Result<(), Error> {
        if out.len() > MAX_LEAVES {
            return Err(Error::new(0, format!("a value with more than {MAX_LEAVES} scalars")));
        }
        match self.resolve(ty)? {
            Ty::Int(b @ 1..=64) => out.push(Leaf { ty: container(*b), bits: *b, offset: base }),
            // The low word, then the high one, wherever each lies.
            Ty::Int(128) => {
                let (low, high) = if self.order == ByteOrder::Big { (8, 0) } else { (0, 8) };
                out.push(Leaf { ty: Type::I64, bits: 64, offset: base + low });
                out.push(Leaf { ty: Type::I64, bits: 64, offset: base + high });
            }
            // A wider integer: words of 64 bits, the lowest first, the last
            // one as wide as what is left (see `crate::wide`).
            Ty::Int(b) if *b > 64 => {
                let bytes = (*b as u64).div_ceil(8);
                for i in 0..b.div_ceil(64) {
                    let bits = (*b - 64 * i).min(64);
                    let low = 8 * i as u64;
                    let offset = match self.order {
                        ByteOrder::Little => low,
                        ByteOrder::Big => bytes - low - (bits as u64).div_ceil(8),
                    };
                    out.push(Leaf { ty: container(bits), bits, offset: base + offset });
                }
            }
            // Its bits, as those of an integer.
            Ty::Half => out.push(Leaf { ty: if call { Type::F32 } else { Type::I16 }, bits: 16, offset: base }),
            Ty::Float => out.push(Leaf { ty: Type::F32, bits: 0, offset: base }),
            Ty::Double => out.push(Leaf { ty: Type::F64, bits: 0, offset: base }),
            Ty::Ptr => out.push(Leaf { ty: Type::Ptr, bits: 0, offset: base }),
            Ty::Struct(fields, packed) => {
                let (offsets, _) = self.offsets(fields, *packed)?;
                for (f, o) in fields.iter().zip(offsets) {
                    self.add_leaves(f, base + o, call, out)?;
                }
            }
            // The bits of the significand, then those of the sign and the
            // exponent.
            Ty::X86Fp80 if self.x87 => self.add_leaves(&Ty::Int(80), base, call, out)?,
            t @ Ty::Vector(_, e) if *self.resolve(e)? == Ty::X86Fp80 => {
                return Err(Error::new(0, format!("values of type {} are not supported", show(t))));
            }
            t @ (Ty::Array(n, e) | Ty::Vector(n, e)) => {
                if call && matches!(t, Ty::Vector(..)) && *self.resolve(e)? == Ty::Half {
                    use crate::abi::Abi;
                    let known = match self.abi {
                        Abi::SysV => matches!(n, 1..=4 | 8),
                        Abi::Aapcs64 | Abi::Apple64 | Abi::WinA64 => matches!(n, 4 | 8),
                        _ => false,
                    };
                    if !known {
                        return Err(Error::new(
                            0,
                            format!("a value of type {} in a call is not supported on this target", show(t)),
                        ));
                    }
                }
                let call = call && matches!(t, Ty::Array(..));
                if *n as usize > MAX_LEAVES {
                    return Err(Error::new(0, format!("a value with more than {MAX_LEAVES} scalars")));
                }
                let size = self.size(e)?;
                for i in 0..*n {
                    self.add_leaves(e, base + i * size, call, out)?;
                }
            }
            t => {
                let why = wide_float(t).unwrap_or_else(|| format!("values of type {} are not supported", show(t)));
                return Err(Error::new(0, why));
            }
        }
        Ok(())
    }
}

/// Why a float wider than 64 bits is refused: the `long double` of C for
/// most targets, which the import has no arithmetic for but on x86-64 and
/// i686 ([`Layout::leaves`]).
pub fn wide_float(ty: &Ty) -> Option<String> {
    matches!(ty, Ty::X86Fp80 | Ty::Fp128 | Ty::PpcFp128).then(|| {
        format!("{} (the `long double` of C for this target) is not supported: floats have 32 or 64 bits", show(ty))
    })
}

/// A type as LLVM writes it.
pub fn show(ty: &Ty) -> String {
    match ty {
        Ty::Void => "void".into(),
        Ty::Int(b) => format!("i{b}"),
        Ty::Half => "half".into(),
        Ty::BFloat => "bfloat".into(),
        Ty::Float => "float".into(),
        Ty::Double => "double".into(),
        Ty::X86Fp80 => "x86_fp80".into(),
        Ty::Fp128 => "fp128".into(),
        Ty::PpcFp128 => "ppc_fp128".into(),
        Ty::Ptr => "ptr".into(),
        Ty::Label => "label".into(),
        Ty::Metadata => "metadata".into(),
        Ty::Token => "token".into(),
        Ty::Array(n, e) => format!("[{n} x {}]", show(e)),
        Ty::Vector(n, e) => format!("<{n} x {}>", show(e)),
        Ty::Struct(f, packed) => {
            let inner = f.iter().map(show).collect::<Vec<_>>().join(", ");
            if *packed { format!("<{{ {inner} }}>") } else { format!("{{ {inner} }}") }
        }
        Ty::Named(n) => format!("%{n}"),
        Ty::Func(r, p, v) => {
            let mut ps: Vec<String> = p.iter().map(show).collect();
            if *v {
                ps.push("...".into());
            }
            format!("{} ({})", show(r), ps.join(", "))
        }
        Ty::Opaque => "opaque".into(),
    }
}
