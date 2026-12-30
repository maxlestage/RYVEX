//! Small copies, fills and comparisons inlined.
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
//!
//! Copies and fills of up to [`MAX_WIDE`] bytes are vectors of 16 bytes, on
//! the targets that have them ([`run_wide`], once at the end: until then the
//! call says more than its accesses). The last vector overlaps the one before
//! it where the size is no multiple of 16. Code that is to be small keeps the
//! calls.
//!
//! `memcmp` and `bcmp` of a small constant size whose result is only compared
//! with zero read both sides by words, the last two of which may overlap (7
//! bytes are two words of 4): `(a0 ^ b0 | a1 ^ b1) != 0`. That of one byte is the
//! difference of the two, whatever reads it. Where the target reads words at an
//! aligned address alone, only what is known to be aligned is so; and code that
//! is to be small makes one comparison at most.

use crate::util::pointer_mask;
use ryvex_ir::{BinOp, CastOp, Function, ICond, Inst, Lane, Term, Type, Value, Wrap};

/// The largest copy or fill inlined, in bytes.
pub const MAX_INLINE: u64 = 32;

/// The largest copy or fill written with vectors, in bytes.
pub const MAX_WIDE: u64 = 128;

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

/// What a call does, when it can be inlined: `Copy(dst, src, n)`,
/// `Fill(dst, byte, n)`, or `Compare(a, b, n)`.
enum Op {
    Copy(Value, Value, u64),
    Fill(Value, u8, u64),
    Compare(Value, Value, u64),
}

/// Whether `v` is only read to know if it is zero.
fn only_tested(f: &Function, v: Value) -> bool {
    let zero = |x: Value| matches!(f.inst(x), Inst::Iconst(0));
    f.blocks.iter().all(|b| {
        b.insts.iter().all(|&u| match *f.inst(u) {
            Inst::Icmp(ICond::Eq | ICond::Ne, x, y) if x == v || y == v => zero(x) || zero(y),
            ref inst => {
                let mut read = false;
                inst.for_each_arg(|x| read |= x == v);
                !read
            }
        }) && match &b.term {
            Term::Br(..) => true,
            term => term.arg() != Some(v),
        }
    })
}

/// The pieces of a comparison of `n` bytes: the offsets, and the type of
/// all, the last overlapping the one before it where `n` is no multiple of it.
fn compared(n: u64) -> (Vec<i32>, Type) {
    let widest = if pointer_mask() == 0xffff_ffff { 4 } else { 8 };
    let t = [Type::I64, Type::I32, Type::I16, Type::I8]
        .into_iter()
        .find(|t| u64::from(t.bytes()) <= n.min(widest))
        .expect("a byte at least");
    let size = u64::from(t.bytes());
    let mut offsets: Vec<i32> = (0..n / size).map(|k| (k * size) as i32).collect();
    if !n.is_multiple_of(size) {
        offsets.push((n - size) as i32);
    }
    (offsets, t)
}

fn compare<const ANY: bool, const SMALL: bool>(f: &Function, v: Value, args: &[Value]) -> Option<Op> {
    let Inst::Iconst(n) = *f.inst(args[2]) else { return None };
    let op = Op::Compare(args[0], args[1], n);
    if n <= 1 {
        return Some(op);
    }
    // Four words of each side at most.
    if n > if pointer_mask() == 0xffff_ffff { 16 } else { 32 } || !only_tested(f, v) {
        return None;
    }
    let (offsets, t) = compared(n);
    let said = f.call_align(v).unwrap_or(1);
    let aligned = |p: Value| offsets.iter().all(|&off| at(known_align(f, p).max(said), off) >= t.bytes());
    ((offsets.len() == 1 || !SMALL) && (ANY || aligned(args[0]) && aligned(args[1]))).then_some(op)
}

fn op<const ANY: bool, const SMALL: bool>(f: &Function, v: Value) -> Option<Op> {
    let Inst::Call(name, args, _) = f.inst(v) else { return None };
    if matches!(name.as_str(), "memcmp" | "bcmp") && args.len() == 3 && f.ty(v) == Some(Type::I32) {
        return compare::<ANY, SMALL>(f, v, args);
    }
    moved(f, v).filter(|op| matches!(op, Op::Copy(.., n) | Op::Fill(.., n) if *n <= MAX_INLINE))
}

/// The copy or the fill of a constant size, not 0, that `v` calls for.
fn moved(f: &Function, v: Value) -> Option<Op> {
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
    if n == 0 {
        return None;
    }
    match name.as_str() {
        "memcpy" | "memmove" => Some(Op::Copy(args[0], args[1], n)),
        "memset" => Some(Op::Fill(args[0], konst(args[1])? as u8, n)),
        _ => None,
    }
}

/// Writes the copies and the fills of more than [`MAX_INLINE`] bytes, up to
/// [`MAX_WIDE`], with vectors of 16 bytes, for a target that has them and
/// reads them at any address. Returns whether the function changed.
pub fn run_wide(f: &mut Function) -> bool {
    let lanes = Type::Vector(Lane::I8);
    let mut changed = false;
    for b in 0..f.blocks.len() {
        let ends = f.invoke_call(ryvex_ir::Block(b as u32));
        let calls: Vec<(Value, Op)> = f.blocks[b]
            .insts
            .iter()
            .filter(|&&v| Some(v) != ends)
            .filter_map(|&v| moved(f, v).map(|op| (v, op)))
            .filter(
                |(_, op)| matches!(op, Op::Copy(.., n) | Op::Fill(.., n) if (MAX_INLINE + 1..=MAX_WIDE).contains(n)),
            )
            .collect();
        for (v, op) in calls {
            let said = f.call_align(v).unwrap_or(1);
            let mut new = vec![];
            let mut push = |f: &mut Function, inst, ty, align: Option<u32>| {
                let v = f.add_inst(inst, ty);
                if let Some(align) = align {
                    f.set_align(v, below(align, lanes));
                }
                new.push(v);
                v
            };
            let offsets = |n: u64| (0..n.div_ceil(16)).map(move |k| (16 * k).min(n - 16) as i32);
            let to = match op {
                Op::Copy(to, from, n) => {
                    let (a, z) = (known_align(f, from).max(said), known_align(f, to).max(said));
                    // Those of a `memmove` may overlap.
                    let read: Vec<(i32, Value)> = offsets(n)
                        .map(|off| (off, push(f, Inst::Load(from, off), Some(lanes), Some(at(a, off)))))
                        .collect();
                    for (off, x) in read {
                        push(f, Inst::Store(x, to, off), None, Some(at(z, off)));
                    }
                    to
                }
                Op::Fill(to, byte, n) => {
                    let z = known_align(f, to).max(said);
                    let mut bytes = [0; 32];
                    bytes[..16].fill(byte);
                    let x = push(f, Inst::VConst(bytes), Some(lanes), None);
                    for off in offsets(n) {
                        push(f, Inst::Store(x, to, off), None, Some(at(z, off)));
                    }
                    to
                }
                Op::Compare(..) => unreachable!("a copy or a fill"),
            };
            let i = f.blocks[b].insts.iter().position(|&x| x == v).expect("in its block");
            f.blocks[b].insts.splice(i..=i, new);
            if f.ty(v).is_some() {
                f.replace_uses(v, to);
            }
            f.insts[v.index()].inst = Inst::Nop;
            changed = true;
        }
    }
    changed
}

/// Runs the pass, for a target that reads words at an aligned address.
/// Returns whether the function changed.
pub fn run(f: &mut Function) -> bool {
    run_for::<false, false>(f)
}

/// Runs the pass, for a target that reads words at `ANY` address or not, and
/// code that is to be `SMALL` or not. Returns whether the function changed.
pub fn run_for<const ANY: bool, const SMALL: bool>(f: &mut Function) -> bool {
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
        .find_map(|(b, i, v)| op::<ANY, SMALL>(f, v).map(|op| (b, i, op)))
    {
        let v = f.blocks[b].insts[i];
        // What the call says of its addresses (the types of C).
        let said = f.call_align(v).unwrap_or(1);
        let mut new = vec![];
        let result = match op {
            Op::Compare(_, _, 0) => {
                new.push(f.add_inst(Inst::Iconst(0), Some(Type::I32)));
                new[0]
            }
            Op::Compare(a, b, n) => {
                let aligned = [known_align(f, a).max(said), known_align(f, b).max(said)];
                let (offsets, t) = compared(n);
                let mut push = |f: &mut Function, inst, ty| {
                    let v = f.add_inst(inst, Some(ty));
                    new.push(v);
                    v
                };
                let several = offsets.len() > 1;
                let mut differ = None;
                let mut last = None;
                for off in offsets {
                    let [x, y] = [(a, aligned[0]), (b, aligned[1])].map(|(p, align)| {
                        let x = push(f, Inst::Load(p, off), t);
                        f.set_align(x, below(at(align, off), t));
                        // Computed at the width of a register.
                        let word = t.bytes() < 4 && (several || n == 1);
                        if word { push(f, Inst::Cast(CastOp::Zext, x), Type::I32) } else { x }
                    });
                    if several {
                        let ty = f.value_type(x);
                        let d = push(f, Inst::Bin(BinOp::Xor, x, y, Wrap::default()), ty);
                        differ = Some(match differ {
                            Some(e) => push(f, Inst::Bin(BinOp::Or, e, d, Wrap::default()), ty),
                            None => d,
                        });
                    }
                    last = Some((x, y));
                }
                let (x, y) = last.expect("a piece at least");
                if n == 1 {
                    push(f, Inst::Bin(BinOp::Sub, x, y, Wrap::default()), Type::I32)
                } else {
                    let (x, y) = match differ {
                        Some(d) => {
                            let ty = f.value_type(d);
                            (d, push(f, Inst::Iconst(0), ty))
                        }
                        None => (x, y),
                    };
                    let c = push(f, Inst::Icmp(ICond::Ne, x, y), Type::I8);
                    push(f, Inst::Cast(CastOp::Zext, c), Type::I32)
                }
            }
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
        // A copy or a fill returned its first argument.
        if f.ty(v).is_some() {
            f.replace_uses(v, result);
        }
        f.insts[v.index()].inst = Inst::Nop;
        changed = true;
    }
    changed
}
