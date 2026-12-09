//! Sizes, alignments and offsets of LLVM types, as the data layouts of the
//! 64-bit targets give them (pointers of 64 bits, either byte order), and
//! the scalar elements (leaves) RYVEX keeps of each type.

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
    /// The most a vector is aligned to (`v128:64` on s390x: 8 bytes).
    vector_align: u64,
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

impl<'m> Layout<'m> {
    pub fn new(types: &'m HashMap<String, Ty>, target: Target, datalayout: Option<&str>) -> Result<Layout<'m>, Error> {
        let arch = target.arch;
        let Some(abi) = Abi::of(target) else {
            return Err(Error::new(0, format!("importing LLVM IR for {} is not supported", target.name())));
        };
        let order = arch.byte_order();
        let mut i128_align = 16;
        let mut vector_align = u64::MAX;
        if let Some(dl) = datalayout {
            for spec in dl.split('-') {
                if (spec == "E") != (order == ByteOrder::Big) && (spec == "E" || spec == "e") {
                    let (theirs, ours) = if spec == "E" { ("big", "little") } else { ("little", "big") };
                    return Err(Error::new(
                        0,
                        format!("the module has a {theirs}-endian data layout: {} is {ours}-endian", arch.name()),
                    ));
                }
                if let Some(rest) = spec.strip_prefix("v128:") {
                    vector_align =
                        rest.split(':').next().and_then(|a| a.parse::<u64>().ok()).map_or(u64::MAX, |a| a / 8);
                }
                if let Some(rest) = spec.strip_prefix("p:") {
                    let size = rest.split(':').next().unwrap_or("64");
                    if size != "64" {
                        return Err(Error::new(0, format!("pointers of {size} bits are not supported")));
                    }
                }
                if let Some(rest) = spec.strip_prefix("i128:") {
                    i128_align = rest.split(':').next().and_then(|a| a.parse::<u64>().ok()).map_or(16, |a| a / 8);
                }
            }
            if !dl.contains("i128:") {
                i128_align = 8;
            }
        }
        Ok(Layout { types, arch, abi, order, i128_align, vector_align })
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

    pub fn align(&self, ty: &Ty) -> Result<u64, Error> {
        Ok(match self.resolve(ty)? {
            Ty::Int(b) => match b {
                0..=8 => 1,
                9..=16 => 2,
                17..=32 => 4,
                33..=64 => 8,
                _ => self.i128_align,
            },
            Ty::Half | Ty::BFloat => 2,
            Ty::Float => 4,
            Ty::Double | Ty::Ptr => 8,
            Ty::X86Fp80 | Ty::Fp128 | Ty::PpcFp128 => 16,
            Ty::Array(_, e) => self.align(e)?,
            Ty::Vector(n, e) => (n * self.size(e)?).next_power_of_two().clamp(1, self.vector_align.max(1)),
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
            Ty::Vector(n, e) => (n * self.size(e)?).next_multiple_of(self.align(ty)?),
            Ty::Struct(fields, packed) => self.offsets(fields, *packed)?.1,
            _ => self.align(ty)?,
        })
    }

    /// The bytes a store of the type writes: the size without the padding of
    /// an integer of an odd width.
    pub fn store_size(&self, ty: &Ty) -> Result<u64, Error> {
        match self.resolve(ty)? {
            Ty::Int(b) => Ok((*b as u64).div_ceil(8)),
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
        self.add_leaves(ty, 0, &mut out)?;
        Ok(out)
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

    fn add_leaves(&self, ty: &Ty, base: u64, out: &mut Vec<Leaf>) -> Result<(), Error> {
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
            // one as wide as what is left. It is only read, written,
            // widened and cut.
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
            Ty::Float => out.push(Leaf { ty: Type::F32, bits: 0, offset: base }),
            Ty::Double => out.push(Leaf { ty: Type::F64, bits: 0, offset: base }),
            Ty::Ptr => out.push(Leaf { ty: Type::Ptr, bits: 0, offset: base }),
            Ty::Struct(fields, packed) => {
                let (offsets, _) = self.offsets(fields, *packed)?;
                for (f, o) in fields.iter().zip(offsets) {
                    self.add_leaves(f, base + o, out)?;
                }
            }
            Ty::Array(n, e) | Ty::Vector(n, e) => {
                if *n as usize > MAX_LEAVES {
                    return Err(Error::new(0, format!("a value with more than {MAX_LEAVES} scalars")));
                }
                let size = self.size(e)?;
                for i in 0..*n {
                    self.add_leaves(e, base + i * size, out)?;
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
/// most targets, which RYVEX has no arithmetic for.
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
