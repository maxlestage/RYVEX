//! Small copies and fills inlined.
//!
//! `memcpy`, `memmove` and `memset` with a small constant size are replaced by
//! the loads and stores they do: a copy of one `u64` is one load and one store,
//! not a call into the C library. The loads of a copy all come before its
//! stores, so overlapping regions (`memmove`) are copied right. The pieces are
//! the widest that fit (8, 4, 2, then 1 byte), or the whole vector that one of
//! the two is a slot of; the result of the call (its
//! first argument) replaces the call. The loads and stores then go through
//! [`crate::sroa`] and [`crate::mem2reg`] like any other. The addresses of
//! the C library's functions may have any alignment: a piece whose address
//! may be less aligned than its size says so ([`Function::align`]: that of
//! a slot of the frame, or what the call says of its addresses,
//! [`Function::call_align`], else 1), and the targets that refuse a
//! misaligned access read and write it in pieces they take.

use ryvex_ir::{Function, Inst, Type, Value};

/// The largest copy or fill inlined, in bytes.
pub const MAX_INLINE: u64 = 32;

/// The type of the vector that a slot of `n` bytes at `a` is read or written
/// as, if it is one of 16 or 32 bytes: a copy of it is one access, and the
/// slot a value.
fn whole_vector(f: &Function, a: Value, n: u64) -> Option<Type> {
    if !matches!(n, 16 | 32) || !matches!(*f.inst(a), Inst::Slot { size, .. } if u64::from(size) == n) {
        return None;
    }
    f.blocks.iter().flat_map(|b| &b.insts).find_map(|&v| {
        let t = match *f.inst(v) {
            Inst::Load(p, 0) if p == a => f.ty(v)?,
            Inst::Store(x, p, 0) if p == a => f.ty(x)?,
            _ => return None,
        };
        (t.is_vector() && u64::from(t.bytes()) == n).then_some(t)
    })
}

/// The pieces of `n` bytes: (offset, type), widest first.
fn pieces(n: u64) -> Vec<(i32, Type)> {
    let mut out = vec![];
    let mut off = 0u64;
    for t in [Type::I64, Type::I32, Type::I16, Type::I8] {
        while n - off >= t.bytes() as u64 {
            out.push((off as i32, t));
            off += t.bytes() as u64;
        }
    }
    out
}

/// The alignment known of an address: that of a slot of the frame or of
/// memory of `alloca`; 1 for any other.
fn known_align(f: &Function, p: Value) -> u32 {
    match *f.inst(p) {
        Inst::Slot { align, .. } | Inst::Alloca(_, align) => align.max(1),
        _ => 1,
    }
}

/// The alignment of `addr + off`, `addr` aligned to `align`.
fn at(align: u32, off: i32) -> u32 {
    match off {
        0 => align,
        off => align.min(1 << off.trailing_zeros()),
    }
}

/// The alignment an access of type `t` says: `align` when it is below the
/// size of the access, else none (0).
fn below(align: u32, t: Type) -> u32 {
    if align < t.bytes() { align } else { 0 }
}

/// What a call does, when it can be inlined: `Copy(dst, src, n)` or
/// `Fill(dst, byte, n)`.
enum Op {
    Copy(Value, Value, u64),
    Fill(Value, u8, u64),
}

fn op(f: &Function, v: Value) -> Option<Op> {
    let Inst::Call(name, args, _) = f.inst(v) else { return None };
    let konst = |x: Value| match f.inst(x) {
        Inst::Iconst(k) if f.ty(x).is_some_and(Type::is_int) => Some(*k),
        _ => None,
    };
    // The call must return nothing or the pointer it was given.
    if args.len() != 3 || f.ty(v).is_some_and(|t| t != Type::Ptr) {
        return None;
    }
    let n = konst(args[2])?;
    if n == 0 || n > MAX_INLINE {
        return None;
    }
    match name.as_str() {
        "memcpy" | "memmove" => Some(Op::Copy(args[0], args[1], n)),
        "memset" => Some(Op::Fill(args[0], konst(args[1])? as u8, n)),
        _ => None,
    }
}

/// Runs the pass. Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    let mut changed = false;
    // One call at a time, the blocks in place, so that replacing the result of
    // a call reaches every later use, in its own block too.
    // The call of an `invoke` stays a call: its block ends with it.
    while let Some((b, i, op)) = f
        .blocks
        .iter()
        .enumerate()
        .flat_map(|(b, data)| data.insts.iter().enumerate().map(move |(i, &v)| (b, i, v)))
        .filter(|&(b, _, v)| f.invoke_call(ryvex_ir::Block(b as u32)) != Some(v))
        .find_map(|(b, i, v)| op(f, v).map(|op| (b, i, op)))
    {
        let v = f.blocks[b].insts[i];
        // What the call says of its addresses (the types of C).
        let said = f.call_align(v).unwrap_or(1);
        let mut new = vec![];
        let dst = match op {
            Op::Copy(dst, src, n) => {
                let (from, to) = (known_align(f, src).max(said), known_align(f, dst).max(said));
                let whole = [src, dst].into_iter().find_map(|a| whole_vector(f, a, n));
                let loaded: Vec<(i32, Value)> = whole
                    .map_or_else(|| pieces(n), |t| vec![(0, t)])
                    .into_iter()
                    .map(|(off, t)| {
                        let x = f.add_inst(Inst::Load(src, off), Some(t));
                        f.set_align(x, below(at(from, off), t));
                        new.push(x);
                        (off, x)
                    })
                    .collect();
                for (off, x) in loaded {
                    let s = f.add_inst(Inst::Store(x, dst, off), None);
                    f.set_align(s, below(at(to, off), f.value_type(x)));
                    new.push(s);
                }
                dst
            }
            Op::Fill(dst, byte, n) => {
                let to = known_align(f, dst).max(said);
                for (off, t) in pieces(n) {
                    let pattern = u64::from_le_bytes([byte; 8]) & t.mask();
                    let k = f.add_inst(Inst::Iconst(pattern), Some(t));
                    new.push(k);
                    let s = f.add_inst(Inst::Store(k, dst, off), None);
                    f.set_align(s, below(at(to, off), t));
                    new.push(s);
                }
                dst
            }
        };
        f.blocks[b].insts.splice(i..=i, new);
        // The call returned its first argument.
        if f.ty(v).is_some() {
            f.replace_uses(v, dst);
        }
        f.insts[v.index()].inst = Inst::Nop;
        changed = true;
    }
    changed
}
