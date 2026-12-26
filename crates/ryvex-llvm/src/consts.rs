//! Constants: their value when it is a number or the address of a symbol plus
//! an offset, and the bytes and relocations of global variables.

use crate::Error;
use crate::layout::{Layout, show};
use crate::llvm::{Const, ConstExpr, Global, Linkage, Ty};
use ryvex_codegen::quad;
use ryvex_ir::{Data, Reloc};

/// The value of a scalar constant known without running code.
#[derive(Clone, Debug, PartialEq)]
pub enum CVal {
    Int(i128),
    /// The address of a symbol plus an offset.
    Addr(String, i64),
    /// The distance between two addresses, the first minus the second:
    /// what a relative pointer holds.
    Diff((String, i64), (String, i64)),
}

/// The RYVEX name of an LLVM global: `\01` (do not mangle) dropped, numbered
/// globals named.
pub fn symbol(name: &str) -> String {
    let name = name.strip_prefix('\u{1}').unwrap_or(name);
    if !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) {
        format!("__llvm_unnamed_{name}")
    } else {
        name.to_string()
    }
}

/// The linkage of a definition in the IR of RYVEX. Only `linkonce_odr`
/// promises that every module has the same definition: `linkonce`, `weak`
/// and `common` (the `int x;` of C with `-fcommon`) may be replaced by
/// another one, and `weak_odr`, an explicit instantiation of a template,
/// must be kept when the module does not use it. A definition
/// `available_externally` is that of another module, whose copy here is the
/// module's own, where it has one (see the module `translate`).
pub fn linkage(l: Linkage) -> ryvex_ir::Linkage {
    match l {
        Linkage::External | Linkage::ExternWeak => ryvex_ir::Linkage::Export,
        Linkage::Private | Linkage::Internal | Linkage::AvailableExternally | Linkage::Appending => {
            ryvex_ir::Linkage::Local
        }
        Linkage::LinkOnceOdr => ryvex_ir::Linkage::Once,
        Linkage::LinkOnce | Linkage::Weak | Linkage::WeakOdr | Linkage::Common => ryvex_ir::Linkage::Weak,
    }
}

/// The section a definition names, as the objects of a system write it: the
/// type and the attributes that follow the name of a section of Mach-O
/// (`__TEXT,__StaticInit,regular,pure_instructions`) are those RYVEX gives it.
pub fn section(name: &Option<String>, os: ryvex_codegen::Os) -> Option<String> {
    let name = name.as_deref()?;
    if os != ryvex_codegen::Os::Macos {
        return Some(name.to_string());
    }
    let parts: Vec<&str> = name.split(',').take(2).map(str::trim).collect();
    Some(parts.join(","))
}

/// The aliases of a module that name the same definition as their aliasee
/// wherever they are read, which takes their place.
pub type Aliases = std::collections::HashMap<String, (Ty, Const)>;

/// The offset of `getelementptr source, base, indices` from `base`, with
/// constant indices.
pub fn gep_offset(lay: &Layout, source: &Ty, indices: &[i128]) -> Result<i64, Error> {
    let Some((&first, rest)) = indices.split_first() else { return Ok(0) };
    let mut off = (first as i64).wrapping_mul(lay.size(source)? as i64);
    let mut cur = source.clone();
    for &i in rest {
        let (o, t) = match lay.resolve(&cur)? {
            Ty::Struct(..) => lay.element(&cur, i as u64)?,
            Ty::Array(_, e) | Ty::Vector(_, e) => {
                let size = lay.size(e)? as i64;
                off = off.wrapping_add((i as i64).wrapping_mul(size));
                cur = (**e).clone();
                continue;
            }
            t => return Err(Error::new(0, format!("getelementptr into {}", show(t)))),
        };
        off = off.wrapping_add(o as i64);
        cur = t;
    }
    Ok(off)
}

/// The value of a scalar constant, if it is known without code: `None` for
/// what is not a number or an address.
pub fn eval(lay: &Layout, aliases: &Aliases, ty: &Ty, c: &Const) -> Result<Option<CVal>, Error> {
    eval_depth(lay, aliases, ty, c, 0)
}

fn eval_depth(lay: &Layout, aliases: &Aliases, ty: &Ty, c: &Const, depth: u32) -> Result<Option<CVal>, Error> {
    if depth > 64 {
        return Err(Error::new(0, "constant expressions nested too deep, or aliases in a cycle"));
    }
    let ev = |t: &Ty, c: &Const| eval_depth(lay, aliases, t, c, depth + 1);
    Ok(match c {
        Const::Int(x) => Some(CVal::Int(*x)),
        Const::Null | Const::Zero | Const::Undef | Const::Poison => {
            if matches!(lay.resolve(ty)?, Ty::Int(_) | Ty::Ptr) { Some(CVal::Int(0)) } else { None }
        }
        Const::Global(name) => match aliases.get(name) {
            Some((t, c)) => ev(t, c)?,
            None => Some(CVal::Addr(symbol(name), 0)),
        },
        Const::Expr(e) => match &**e {
            ConstExpr::Gep { source, base, indices } => {
                let mut idx = vec![];
                for (t, c) in indices {
                    match ev(t, c)? {
                        Some(CVal::Int(i)) => idx.push(i),
                        _ => return Ok(None),
                    }
                }
                let off = gep_offset(lay, source, &idx)?;
                match ev(&base.0, &base.1)? {
                    Some(CVal::Addr(s, o)) => Some(CVal::Addr(s, o.wrapping_add(off))),
                    Some(CVal::Int(i)) => Some(CVal::Int(i.wrapping_add(off as i128))),
                    Some(CVal::Diff(..)) | None => None,
                }
            }
            ConstExpr::Cast { op, value, to } => {
                let v = ev(&value.0, &value.1)?;
                let ptr_bits = 8 * lay.ptr_bytes as u32;
                let from_bits = match lay.resolve(&value.0)? {
                    Ty::Int(b) => *b,
                    _ => ptr_bits,
                };
                let to_bits = match lay.resolve(to)? {
                    Ty::Int(b) => *b,
                    Ty::Ptr => ptr_bits,
                    _ => return Ok(None),
                };
                match (op.as_str(), v) {
                    ("ptrtoint" | "ptrtoaddr" | "inttoptr" | "bitcast" | "addrspacecast", Some(CVal::Addr(s, o)))
                        if to_bits >= ptr_bits =>
                    {
                        Some(CVal::Addr(s, o))
                    }
                    (
                        "ptrtoint" | "ptrtoaddr" | "inttoptr" | "bitcast" | "addrspacecast" | "zext" | "trunc",
                        Some(CVal::Int(i)),
                    ) => Some(CVal::Int(truncate(zero_ext(i, from_bits), to_bits))),
                    ("sext", Some(CVal::Int(i))) => Some(CVal::Int(truncate(sign_ext(i, from_bits), to_bits))),
                    // A distance cut to 32 bits: the linker checks that it fits.
                    ("trunc", Some(CVal::Diff(a, b))) if to_bits >= 32 => Some(CVal::Diff(a, b)),
                    _ => None,
                }
            }
            ConstExpr::Bin { op, a, b } => {
                let bits = match lay.resolve(&a.0)? {
                    Ty::Int(b) => *b,
                    _ => 64,
                };
                match (ev(&a.0, &a.1)?, ev(&b.0, &b.1)?) {
                    (Some(CVal::Int(x)), Some(CVal::Int(y))) => {
                        let r = match op.as_str() {
                            "add" => x.wrapping_add(y),
                            "sub" => x.wrapping_sub(y),
                            "mul" => x.wrapping_mul(y),
                            "and" => x & y,
                            "or" => x | y,
                            "xor" => x ^ y,
                            "shl" => x.wrapping_shl(y as u32),
                            "lshr" => (zero_ext(x, bits) as u128 >> (y as u32 & 127)) as i128,
                            "ashr" => sign_ext(x, bits) >> (y as u32 & 127),
                            _ => return Ok(None),
                        };
                        Some(CVal::Int(truncate(r, bits)))
                    }
                    (Some(CVal::Addr(s, o)), Some(CVal::Int(y))) if op == "add" => Some(CVal::Addr(s, o + y as i64)),
                    (Some(CVal::Int(x)), Some(CVal::Addr(s, o))) if op == "add" => Some(CVal::Addr(s, o + x as i64)),
                    (Some(CVal::Addr(s, o)), Some(CVal::Int(y))) if op == "sub" => Some(CVal::Addr(s, o - y as i64)),
                    (Some(CVal::Addr(s1, o1)), Some(CVal::Addr(s2, o2))) if op == "sub" && s1 == s2 => {
                        Some(CVal::Int((o1 - o2) as i128))
                    }
                    (Some(CVal::Addr(s1, o1)), Some(CVal::Addr(s2, o2))) if op == "sub" => {
                        Some(CVal::Diff((s1, o1), (s2, o2)))
                    }
                    (Some(CVal::Diff((s, o), b)), Some(CVal::Int(y))) if op == "add" => {
                        Some(CVal::Diff((s, o.wrapping_add(y as i64)), b))
                    }
                    (Some(CVal::Int(x)), Some(CVal::Diff((s, o), b))) if op == "add" => {
                        Some(CVal::Diff((s, o.wrapping_add(x as i64)), b))
                    }
                    (Some(CVal::Diff((s, o), b)), Some(CVal::Int(y))) if op == "sub" => {
                        Some(CVal::Diff((s, o.wrapping_sub(y as i64)), b))
                    }
                    _ => None,
                }
            }
            // The address of a symbol is known when the program is linked.
            ConstExpr::Icmp { cond, a, b } => match (ev(&a.0, &a.1)?, ev(&b.0, &b.1)?) {
                (Some(CVal::Int(x)), Some(CVal::Int(y))) if matches!(cond.as_str(), "eq" | "ne") => {
                    Some(CVal::Int(((x == y) == (cond == "eq")) as i128))
                }
                _ => None,
            },
        },
        _ => None,
    })
}

/// The low `bits` of `x`, zero-extended.
pub fn zero_ext(x: i128, bits: u32) -> i128 {
    if bits >= 128 { x } else { x & ((1i128 << bits) - 1) }
}

/// The low `bits` of `x`, sign-extended.
pub fn sign_ext(x: i128, bits: u32) -> i128 {
    if bits >= 128 || bits == 0 {
        x
    } else {
        let s = 128 - bits;
        (x << s) >> s
    }
}

fn truncate(x: i128, bits: u32) -> i128 {
    zero_ext(x, bits)
}

/// A global variable as a data object.
pub fn data(lay: &Layout, aliases: &Aliases, g: &Global, init: &Const) -> Result<Data, Error> {
    let size = lay.size(&g.ty)? as usize;
    let mut bytes = vec![0u8; size.max(1)];
    let mut relocs = vec![];
    write(lay, aliases, &symbol(&g.name), &g.ty, init, &mut bytes, 0, &mut relocs)
        .map_err(|e| Error::new(g.line, format!("@{}: {}", g.name, e.message)))?;
    let align = u32::try_from(g.align.unwrap_or(1).max(lay.align(&g.ty)?).max(1))
        .map_err(|_| Error::new(g.line, format!("@{}: an alignment of 4 GiB or more", g.name)))?;
    Ok(Data {
        name: symbol(&g.name),
        linkage: linkage(g.linkage),
        writable: !g.constant,
        align,
        bytes,
        zeros: 0,
        section: None,
        relocs,
    })
}

/// The value of an integer as LLVM writes it: decimal, or in hexadecimal
/// `u0x8000`, and `s0x8000`, whose highest bit set is its sign.
pub fn integer(text: &str) -> Option<Const> {
    let (digits, base, negative) = match (text.strip_prefix("u0x"), text.strip_prefix("s0x"), text.strip_prefix('-')) {
        (Some(digits), ..) | (_, Some(digits), _) => (digits, 16, false),
        (.., Some(digits)) => (digits, 10, true),
        _ => (text, 10, false),
    };
    if digits.is_empty() {
        return None;
    }
    let mut words = vec![0u64];
    for c in digits.chars() {
        let mut carry = u128::from(c.to_digit(base)?);
        for w in &mut words {
            carry += u128::from(*w) * u128::from(base);
            *w = carry as u64;
            carry >>= 64;
        }
        if carry != 0 {
            words.push(carry as u64);
        }
    }
    // A word of sign above.
    words.push(0);
    if text.starts_with('s') {
        let last = words.iter().rposition(|&w| w != 0);
        if let Some(last) = last {
            words[last] |= u64::MAX.checked_shl(64 - words[last].leading_zeros()).unwrap_or(0);
            words[last + 1..].fill(u64::MAX);
        }
    }
    if negative {
        let mut carry = true;
        for w in &mut words {
            (*w, carry) = (!*w).overflowing_add(carry.into());
        }
    }
    // As few words as hold it with its sign.
    while let [.., before, last] = words[..]
        && last == ((before as i64) >> 63) as u64
    {
        words.pop();
    }
    Some(match words[..] {
        [lo] => Const::Int((lo as i64).into()),
        [lo, hi] => Const::Int((u128::from(hi) << 64 | u128::from(lo)) as i128),
        _ => Const::Words(words),
    })
}

/// The word `i` of an integer of words, its sign above the last one.
pub fn word(words: &[u64], i: usize) -> u64 {
    let sign = words.last().map_or(0, |&w| ((w as i64) >> 63) as u64);
    words.get(i).copied().unwrap_or(sign)
}

/// The value of a float of type `ty` written in decimal, or in the
/// hexadecimal of C (`0x1.8p3`, which LLVM 23 reads): rounded once, to the
/// format of the type. LLVM 23 writes the shortest text that gives a number
/// back, `1.000000e-01` for the `float` next to 0.1, and the versions before
/// it only the numbers this text is exactly.
pub fn float(text: &str, ty: &Ty) -> Option<Const> {
    let (negative, digits) = match text.split_at_checked(1)? {
        ("-", digits) => (true, digits),
        ("+", digits) => (false, digits),
        _ => (false, text),
    };
    let bits = |f: quad::Format| {
        let bits = quad::parse(digits, f)?;
        Some(if negative { quad::neg(bits, f) } else { bits })
    };
    Some(match ty {
        Ty::Float => Const::Float(float_as_double(bits(quad::SINGLE)? as u32)),
        Ty::Half => Const::OtherFloat(format!("f0x{:04X}", bits(quad::HALF)?)),
        Ty::X86Fp80 => Const::Int(quad::x87_memory(bits(quad::X87)?) as i128),
        Ty::BFloat | Ty::Fp128 | Ty::PpcFp128 => Const::OtherFloat(text.into()),
        _ => Const::Float(f64::from_bits(bits(quad::DOUBLE)? as u64)),
    })
}

/// The bits of an infinity (`+inf`) or of a NaN of type `ty`, as LLVM writes
/// them since version 23: `-qnan` is the NaN of the processors with its
/// sign, `+nan(0x12)` a quiet one with these bits below the highest of the
/// significand, `+snan(0x12)` one that signals, whose highest bit is clear.
/// `None` for another text, another type or bits that do not fit.
pub fn no_number(text: &str, ty: &Ty) -> Option<u128> {
    // The bits of the exponent, and those of the significand that are
    // stored; the first one of x87, always set, is counted apart.
    let (exponent, significand, whole) = match ty {
        Ty::Half => (5, 10, 0),
        Ty::BFloat => (8, 7, 0),
        Ty::Float => (8, 23, 0),
        Ty::Double => (11, 52, 0),
        Ty::X86Fp80 => (15, 63, 1),
        Ty::Fp128 => (15, 112, 0),
        _ => return None,
    };
    let (sign, kind) = match text.split_at_checked(1)? {
        ("+", kind) => (0u128, kind),
        ("-", kind) => (1, kind),
        _ => return None,
    };
    let quiet = 1u128 << (significand - 1);
    let payload = |kind: &str, name: &str| {
        let digits = kind.strip_prefix(name)?.strip_prefix("(0x")?.strip_suffix(')')?;
        u128::from_str_radix(digits, 16).ok().filter(|&p| p < quiet)
    };
    let low = match kind {
        "inf" => 0,
        "qnan" => quiet,
        _ if kind.starts_with('s') => payload(kind, "snan").filter(|&p| p != 0)?,
        _ => quiet | payload(kind, "nan")?,
    };
    let top = sign << exponent | ((1 << exponent) - 1);
    Some((top << whole | whole as u128) << significand | low)
}

/// The bits of a constant of type `half`: written in hexadecimal (`0xH3C00`,
/// or `f0x3C00` since LLVM 22), or a decimal number, which it holds exactly.
pub fn half_bits(c: &Const) -> Option<u16> {
    match c {
        Const::OtherFloat(s) => {
            let digits = s.strip_prefix("0xH").or_else(|| s.strip_prefix("f0x"))?;
            u16::from_str_radix(digits, 16).ok()
        }
        Const::Float(x) => Some(ryvex_codegen::half::from_f64(*x)),
        Const::Int(x) => Some(ryvex_codegen::half::from_f64(*x as f64)),
        _ => None,
    }
}

/// Clears the bits of the last byte that an integer of type `ty` does not
/// have: LLVM writes them zero, and a load counts on it. `field` has the
/// lowest byte first.
fn clear_above(ty: &Ty, field: &mut [u8]) {
    if let (Ty::Int(bits), Some(last)) = (ty, field.last_mut())
        && bits % 8 != 0
    {
        *last &= (1 << (bits % 8)) - 1;
    }
}

/// Writes constant `c` of type `ty` at `at` in `bytes`, the bytes of the
/// object named `own`.
#[allow(clippy::too_many_arguments)]
pub fn write(
    lay: &Layout,
    aliases: &Aliases,
    own: &str,
    ty: &Ty,
    c: &Const,
    bytes: &mut [u8],
    at: usize,
    relocs: &mut Vec<Reloc>,
) -> Result<(), Error> {
    let rty = lay.resolve(ty)?;
    match c {
        Const::Zero | Const::Null | Const::Undef | Const::Poison => return Ok(()),
        Const::Aggregate(_) | Const::Splat(_) if lay.vector_of_bits(rty)?.is_some() => {
            let n = lay.vector_of_bits(rty)?.expect("checked");
            let bit = |c: Option<&Const>| match c.map(|c| eval(lay, aliases, &Ty::Int(1), c)).transpose()?.flatten() {
                Some(CVal::Int(x)) => Ok(x & 1),
                _ => Err(Error::new(0, "an element of a vector of i1 that is not a number")),
            };
            // The first element is the lowest bit, or the highest one on a
            // big-endian target.
            let size = lay.store_size(&Ty::Int(n))? as usize;
            for i in 0..n {
                let element = match c {
                    Const::Aggregate(items) => items.get(i as usize).map(|i| &i.1),
                    Const::Splat(item) => Some(&item.1),
                    _ => None,
                };
                let place = if lay.order == ryvex_ir::ByteOrder::Big { n - 1 - i } else { i };
                // The byte of this bit of the integer.
                let byte = place as usize / 8;
                let byte = if lay.order == ryvex_ir::ByteOrder::Big { size - 1 - byte } else { byte };
                bytes[at + byte] |= (bit(element)? as u8) << (place % 8);
            }
            return Ok(());
        }
        Const::Bytes(b) => {
            if !matches!(rty, Ty::Array(n, _) if *n as usize == b.len()) {
                return Err(Error::new(0, format!("a string of {} bytes in a constant of another size", b.len())));
            }
            bytes[at..at + b.len()].copy_from_slice(b);
            return Ok(());
        }
        Const::Aggregate(items) => {
            lay.in_memory(rty)?;
            match rty {
                Ty::Struct(fields, packed) => {
                    let (offsets, _) = lay.offsets(fields, *packed)?;
                    for ((t, c), o) in items.iter().zip(offsets) {
                        write(lay, aliases, own, t, c, bytes, at + o as usize, relocs)?;
                    }
                }
                Ty::Array(_, e) | Ty::Vector(_, e) => {
                    let size = lay.size(e)? as usize;
                    for (i, (t, c)) in items.iter().enumerate() {
                        write(lay, aliases, own, t, c, bytes, at + i * size, relocs)?;
                    }
                }
                t => return Err(Error::new(0, format!("an aggregate constant of type {}", show(t)))),
            }
            return Ok(());
        }
        Const::Splat(item) => {
            lay.in_memory(rty)?;
            if let Ty::Vector(n, e) = rty {
                let size = lay.size(e)? as usize;
                for i in 0..*n as usize {
                    write(lay, aliases, own, &item.0, &item.1, bytes, at + i * size, relocs)?;
                }
                return Ok(());
            }
            return Err(Error::new(0, "splat of a type that is not a vector"));
        }
        Const::Int(_) | Const::Float(_) | Const::OtherFloat(_) if *rty == Ty::Half => {
            let bits = half_bits(c).ok_or_else(|| Error::new(0, format!("a half written {c:?}")))?;
            lay.order.write(bits.into(), &mut bytes[at..at + 2]);
            return Ok(());
        }
        Const::Float(x) => {
            match rty {
                Ty::Float => lay.order.write(float_bits(*x).into(), &mut bytes[at..at + 4]),
                Ty::Double => lay.order.write(x.to_bits(), &mut bytes[at..at + 8]),
                t => return Err(Error::new(0, format!("constants of type {} are not supported", show(t)))),
            }
            return Ok(());
        }
        Const::Words(words) => {
            let field = &mut bytes[at..at + lay.store_size(rty)? as usize];
            for (i, b) in field.iter_mut().enumerate() {
                *b = (word(words, i / 8) >> (i % 8 * 8)) as u8;
            }
            clear_above(rty, field);
            if lay.order == ryvex_ir::ByteOrder::Big {
                field.reverse();
            }
            return Ok(());
        }
        Const::OtherFloat(s) => {
            return Err(Error::new(0, format!("constants of type {} ({s}) are not supported", show(rty))));
        }
        _ => {}
    }
    let size = lay.store_size(rty)? as usize;
    match eval(lay, aliases, ty, c)? {
        // The low `size` bytes of the number, in the order of the target.
        Some(CVal::Int(x)) => {
            let le = x.to_le_bytes();
            let field = &mut bytes[at..at + size];
            // Its sign above, in an integer wider than 128 bits.
            field.fill(if x < 0 { 0xff } else { 0 });
            let known = size.min(le.len());
            field[..known].copy_from_slice(&le[..known]);
            clear_above(rty, field);
            if lay.order == ryvex_ir::ByteOrder::Big {
                field.reverse();
            }
            Ok(())
        }
        Some(CVal::Addr(symbol, addend)) => {
            let ptr = lay.ptr_bytes as usize;
            if size != ptr {
                return Err(Error::new(
                    0,
                    format!("the address of @{symbol} in {size} bytes: only {ptr}-byte addresses are relocated"),
                ));
            }
            let form = if ptr == 4 { ryvex_ir::RelocForm::Abs32 } else { ryvex_ir::RelocForm::Abs64 };
            relocs.push(Reloc { offset: at as u32, symbol, addend, form });
            Ok(())
        }
        // A relative pointer: the distance from a place of this object, which
        // the relocation counts from the field itself.
        // Windows: an address relative to the image, as the RTTI of Microsoft
        // has them.
        Some(CVal::Diff((symbol, addend), (base, from))) if base == "__ImageBase" && size == 4 => {
            let addend = addend.wrapping_sub(from);
            relocs.push(Reloc { offset: at as u32, symbol, addend, form: ryvex_ir::RelocForm::ImageRel32 });
            Ok(())
        }
        Some(CVal::Diff((symbol, addend), (base, from))) => {
            if size != 4 || base != own {
                return Err(Error::new(
                    0,
                    format!(
                        "the distance from @{base} to @{symbol} in {size} bytes of @{own}: only 4-byte distances \
                         from the object itself are relocated"
                    ),
                ));
            }
            let addend = addend.wrapping_add(at as i64).wrapping_sub(from);
            relocs.push(Reloc { offset: at as u32, symbol, addend, form: ryvex_ir::RelocForm::Rel32 });
            Ok(())
        }
        None => Err(Error::new(0, format!("unsupported constant in an initializer: {c:?}"))),
    }
}
/// The bits of a constant of type `float`, that LLVM writes as a `double`.
/// Those of a NaN are kept, but for the last ones that the `float` does not
/// have: a conversion would make a signaling NaN
/// (`std::numeric_limits<float>::signaling_NaN()`) a quiet one.
pub fn float_bits(x: f64) -> u32 {
    if !x.is_nan() {
        return (x as f32).to_bits();
    }
    let bits = x.to_bits();
    (bits >> 32) as u32 & 0x8000_0000 | 0x7f80_0000 | (bits >> 29) as u32 & 0x7f_ffff
}

/// The `double` LLVM writes for the bits of a `float`.
pub fn float_as_double(bits: u32) -> f64 {
    let x = f32::from_bits(bits);
    if !x.is_nan() {
        return x.into();
    }
    let bits = u64::from(bits);
    f64::from_bits((bits & 0x8000_0000) << 32 | 0x7ff << 52 | (bits & 0x7f_ffff) << 29)
}
