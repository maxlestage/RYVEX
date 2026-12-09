//! Small copies and fills inlined.
//!
//! `memcpy`, `memmove` and `memset` with a small constant size are replaced by
//! the loads and stores they do: a copy of one `u64` is one load and one store,
//! not a call into the C library. The loads of a copy all come before its
//! stores, so overlapping regions (`memmove`) are copied right. The pieces are
//! the widest that fit (8, 4, 2, then 1 byte); the result of the call (its
//! first argument) replaces the call. The loads and stores then go through
//! [`crate::sroa`] and [`crate::mem2reg`] like any other.

use ryvex_ir::{Function, Inst, Type, Value};

/// The largest copy or fill inlined, in bytes.
pub const MAX_INLINE: u64 = 32;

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
        let mut new = vec![];
        let dst = match op {
            Op::Copy(dst, src, n) => {
                let loaded: Vec<(i32, Value)> = pieces(n)
                    .into_iter()
                    .map(|(off, t)| {
                        let x = f.add_inst(Inst::Load(src, off), Some(t));
                        new.push(x);
                        (off, x)
                    })
                    .collect();
                for (off, x) in loaded {
                    new.push(f.add_inst(Inst::Store(x, dst, off), None));
                }
                dst
            }
            Op::Fill(dst, byte, n) => {
                for (off, t) in pieces(n) {
                    let pattern = u64::from_le_bytes([byte; 8]) & t.mask();
                    let k = f.add_inst(Inst::Iconst(pattern), Some(t));
                    new.push(k);
                    new.push(f.add_inst(Inst::Store(k, dst, off), None));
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
