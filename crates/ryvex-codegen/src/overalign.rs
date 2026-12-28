//! Slots of the IR aligned beyond what a frame guarantees: a local
//! `_Alignas(64)`, a structure aligned to a cache line, an `alloca` of
//! LLVM aligned to a page. A backend places its slots at offsets from a
//! register aligned to some number of bytes (the stack pointer of the
//! entry, or a frame pointer derived from it: 16 bytes on most targets, 8
//! on ARMv7); a slot aligned beyond that keeps `align - guaranteed` bytes
//! more, and its address is rounded when the program runs:
//! `(base + offset + bias) & -align`, which lands in what the frame keeps
//! for it whatever the base. As the `alloca`s aligned beyond the stack do,
//! the frame itself is not moved: the stack pointer, the frame pointer, the
//! frame address of the unwinding tables, the registers saved, the home of
//! the variable arguments and the arguments on the stack stay where they
//! are, and the function may take memory from the stack when it runs. The
//! map of the code for a debugger gives such a slot with its rounding
//! ([`crate::srcmap::Slot`]), and its DWARF expression computes the same
//! address.
//!
//! The address is computed in the register that receives it, with no other
//! register but the scratch register of the assembler (where the target
//! keeps one): the instruction stays one a register allocator can compute
//! again in place of a spill.
//!
//! The kernels keep the stack of x86-64 aligned to 8 bytes only
//! (`-mpreferred-stack-boundary=3` of GCC, `-mstack-alignment=8` of clang),
//! in code without the registers of SSE: a slot aligned to 16 has its
//! address rounded there too ([`stack`]). It is per thread, as the red zone
//! ([`crate::red_zone`]) is; [`key`] is part of the key of the code kept by
//! an incremental build ([`crate::reuse`]): nothing for 16.

use std::cell::Cell;

thread_local! {
    static STACK: Cell<u32> = const { Cell::new(16) };
}

/// The alignment of the stack of x86-64 at a call: 16, or 8 within
/// [`scoped`].
pub fn stack() -> u32 {
    STACK.with(Cell::get)
}

/// The stack aligned to `bytes`, 8 or 16, for the code compiled on this
/// thread until the value returned is dropped.
#[must_use]
pub fn scoped(bytes: u32) -> Scope {
    debug_assert!(matches!(bytes, 8 | 16));
    Scope(STACK.with(|c| c.replace(bytes)))
}

/// What [`scoped`] gives: the setting to restore.
pub struct Scope(u32);

impl Drop for Scope {
    fn drop(&mut self) {
        STACK.with(|c| c.set(self.0));
    }
}

/// Bytes for the keys of the code kept: none for a stack aligned to 16.
pub fn key() -> Vec<u8> {
    if stack() == 16 { vec![] } else { vec![stack() as u8] }
}

/// Where a slot of `size` bytes aligned to `align` goes, in a frame whose
/// base is aligned to `guaranteed` bytes (a power of two).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    /// The bytes the frame keeps for the slot.
    pub bytes: u32,
    /// The alignment of its offset in the frame.
    pub align: u32,
    /// 0 when its offset gives its address; otherwise the alignment its
    /// address is rounded to, from `base + offset + bias`.
    pub round: u32,
    /// What is added to the address of the place before it is rounded
    /// down: `round - guaranteed`, 0 for a slot not rounded.
    pub bias: u32,
}

/// The place of a slot (see [`Place`]): its own alignment, up to
/// `guaranteed`, or `align - guaranteed` bytes more and an address rounded
/// to `align` when the program runs.
pub fn place(size: u32, align: u32, guaranteed: u32) -> Place {
    debug_assert!(guaranteed.is_power_of_two());
    let align = align.max(1);
    if align <= guaranteed {
        return Place { bytes: size, align, round: 0, bias: 0 };
    }
    // An alignment that is not a power of two is not one of the IR; the
    // next power of two is kept.
    let align = align.next_power_of_two();
    let bias = align - guaranteed;
    Place { bytes: size.saturating_add(bias), align: guaranteed, round: align, bias }
}

/// The largest frame of a backend that reaches its slots by 32-bit signed
/// offsets, and of the 32-bit targets, in bytes.
pub const FRAME_LIMIT: u64 = i32::MAX as u64;

/// Refuses the frame of a function that would not hold in `limit` bytes:
/// its slots, with all that may go between two of them, `spills` slots of 8
/// bytes, the `outgoing` arguments and the registers saved. The offsets of
/// a larger one would wrap, and its slots lie over the frame of the caller.
pub fn check_frame(
    target: &str,
    function: &str,
    slots: &[(u32, u32)],
    spills: u32,
    outgoing: u32,
    limit: u64,
) -> crate::Result<()> {
    // The registers saved and the padding of the frame are far below.
    const REST: u64 = 4096;
    let slots: u64 = slots.iter().map(|&(size, align)| u64::from(size) + 2 * u64::from(align.max(16))).sum();
    if slots + 8 * u64::from(spills) + u64::from(outgoing) + REST > limit {
        let limit = limit.div_ceil(1 << 30);
        return Err(crate::Error(format!("{target}: @{function}: a frame of more than {limit} GiB")));
    }
    Ok(())
}

/// A program of the IR whose slots are aligned to 16 to 4096 bytes, in
/// frames that call, recurse and take memory from the stack when the
/// program runs (the stack moved by a different amount at each level):
/// `main` returns how many addresses were not aligned, and how many values
/// were not found again after the calls, 0. The tests of the backends
/// compare it with the interpreter.
pub const SAMPLE: &str = r#"fn @check(ptr, i64) -> i64 {
b0:
  v0:ptr = param 0
  v1:i64 = param 1
  v2:i64 = bitcast v0
  v3:i64 = iconst 1
  v4:i64 = sub v1, v3
  v5:i64 = and v2, v4
  v6:i64 = iconst 0
  v7:i8 = icmp ne v5, v6
  v8:i64 = zext v7
  ret v8
}

fn @flat(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 40, 64
  v2:ptr = slot 3, 256
  v3:ptr = slot 16, 16
  v4:i64 = iconst 64
  v5:i64 = iconst 256
  v6:i64 = iconst 16
  store v0, v1+32
  v7:i64 = call @check(v1, v4)
  v8:i64 = call @check(v2, v5)
  v9:i64 = call @check(v3, v6)
  v10:i64 = add v7, v8
  v11:i64 = add v10, v9
  v12:i64 = load v1+32
  v13:i8 = icmp ne v12, v0
  v14:i64 = zext v13
  v15:i64 = add v11, v14
  ret v15
}

fn @deep(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:ptr = slot 24, 64
  v2:ptr = slot 8, 4096
  v3:ptr = slot 100, 128
  v4:ptr = slot 4, 32
  v5:i64 = iconst 64
  v6:i64 = iconst 4096
  v7:i64 = iconst 128
  v8:i64 = iconst 32
  store v0, v1
  store v0, v2
  v9:i64 = call @check(v1, v5)
  v10:i64 = call @check(v2, v6)
  v11:i64 = call @check(v3, v7)
  v12:i64 = call @check(v4, v8)
  v13:i64 = add v9, v10
  v14:i64 = add v11, v12
  v15:i64 = add v13, v14
  v16:i64 = iconst 0
  v17:i8 = icmp eq v0, v16
  br v17, b2, b1
b1:
  v18:i64 = iconst 24
  v19:i64 = mul v0, v18
  v20:ptr = alloca v19, 64
  v21:i64 = call @check(v20, v5)
  store v0, v20
  v22:i64 = iconst 1
  v23:i64 = sub v0, v22
  v24:i64 = call @deep(v23)
  v25:i64 = load v1
  v26:i8 = icmp ne v25, v0
  v27:i64 = zext v26
  v28:i64 = call @check(v1, v5)
  v29:i64 = call @check(v3, v7)
  v30:i64 = load v2
  v31:i8 = icmp ne v30, v0
  v32:i64 = zext v31
  v33:i64 = call @flat(v0)
  v34:i64 = add v15, v21
  v35:i64 = add v34, v24
  v36:i64 = add v35, v27
  v37:i64 = add v36, v28
  v38:i64 = add v37, v29
  v39:i64 = add v38, v32
  v40:i64 = add v39, v33
  ret v40
b2:
  ret v15
}

export fn @main() -> i32 {
b0:
  v0:i64 = iconst 9
  v1:i64 = call @deep(v0)
  v2:i64 = iconst 3
  v3:i64 = call @flat(v2)
  v4:i64 = add v1, v3
  v5:i32 = trunc v4
  ret v5
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_too_large_is_refused() {
        let check = |slots: &[(u32, u32)], spills, limit| check_frame("X", "f", slots, spills, 0, limit);
        assert!(check(&[(1 << 30, 16), ((1 << 30) - 8192, 16)], 4, FRAME_LIMIT).is_ok());
        for (slots, spills) in [(&[(1 << 30, 16), (1 << 30, 16)][..], 0), (&[(u32::MAX, 1)], 0), (&[], 1 << 28)] {
            let e = check(slots, spills, FRAME_LIMIT).unwrap_err();
            assert_eq!(e.0, "X: @f: a frame of more than 2 GiB");
        }
        // A backend that reaches further, whose slots alone would fit.
        let limit = u64::from(u32::MAX);
        assert!(check(&[(9 << 28, 16)], 0, limit).is_ok());
        let e = check(&[(u32::MAX, 1)], 0, limit).unwrap_err();
        assert_eq!(e.0, "X: @f: a frame of more than 4 GiB");
    }

    #[test]
    fn a_rounded_address_stays_in_the_bytes_of_its_slot() {
        for guaranteed in [8u32, 16] {
            for align in [1u32, 2, 8, 16, 32, 64, 128, 4096] {
                for size in [1u32, 3, 64, 100] {
                    let p = place(size, align, guaranteed);
                    if align <= guaranteed {
                        assert_eq!(p, Place { bytes: size, align, round: 0, bias: 0 });
                        continue;
                    }
                    assert_eq!((p.align, p.round, p.bytes), (guaranteed, align, size + align - guaranteed));
                    // Every base the frame can have.
                    for base in (0..2 * align as u64).step_by(guaranteed as usize) {
                        let base = base + 0x7fff_0000;
                        let at = (base + p.bias as u64) & !(p.round as u64 - 1);
                        assert_eq!(at % align as u64, 0);
                        assert!(at >= base && at + size as u64 <= base + p.bytes as u64, "{base:#x} {p:?}");
                    }
                }
            }
        }
    }
}
