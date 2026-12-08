//! Small functions written directly in machine code, for what the IR has no
//! instruction for: atomic operations on memory, and the address of a
//! thread-local variable. A frontend adds the ones it calls to the object of
//! its module; they follow LP64D and only write registers a call may
//! overwrite.
//!
//! The atomic operations use the A extension: `amoswap` and `amoadd` on 4
//! and 8 bytes, `lr` / `sc` loops for the others; on 1 and 2 bytes, which the
//! extension does not know, the loop works on the aligned 4-byte word that
//! holds them and leaves its other bytes as they are. All have the ordering
//! of sequential consistency, whatever ordering the program asked for.
//! Operands and results are 64-bit integers; an operation on 1, 2 or 4 bytes
//! reads the low bytes of its operands and clears the bits above its result.

use crate::inst::*;
use ryvex_codegen::{CodeReloc, CompiledFunction, RelocKind};
use ryvex_ir::Linkage;

/// An atomic operation; the address is the first argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Atomic {
    /// `(addr) -> value`.
    Load,
    /// `(addr, value)`.
    Store,
    /// `(addr, value) -> old`: writes `value`.
    Swap,
    /// `(addr, value) -> old`: adds `value`.
    Add,
    /// `(addr, expected, new) -> (old, written)`: writes `new` if the memory
    /// holds `expected`; the second result (an `i8`) is 1 if it did.
    CompareSwap,
    /// `()`: a full memory barrier.
    Fence,
}

impl Atomic {
    pub const ALL: [Atomic; 6] =
        [Atomic::Load, Atomic::Store, Atomic::Swap, Atomic::Add, Atomic::CompareSwap, Atomic::Fence];

    pub fn name(self) -> &'static str {
        match self {
            Atomic::Load => "load",
            Atomic::Store => "store",
            Atomic::Swap => "swap",
            Atomic::Add => "add",
            Atomic::CompareSwap => "cas",
            Atomic::Fence => "fence",
        }
    }
}

/// The name of the helper of an operation on `size` bytes.
pub fn atomic_name(op: Atomic, size: u32) -> String {
    match op {
        Atomic::Fence => "__ryvex_atomic_fence".into(),
        _ => format!("__ryvex_atomic_{}_{size}", op.name()),
    }
}

/// The thread pointer.
pub const TP: u8 = 4;
const A2: u8 = A0 + 2;

const FENCE_RW_RW: u32 = 0x0330_000f;
const FENCE_RW_W: u32 = 0x0310_000f;
const FENCE_R_RW: u32 = 0x0230_000f;
/// `jalr zero, 0(ra)`.
const RET: u32 = 0x0000_8067;

/// `funct3` of the atomic instructions: words or doublewords.
fn width(size: u32) -> u32 {
    if size == 8 { 3 } else { 2 }
}

/// `lr.w.aqrl` / `lr.d.aqrl rd, (rs1)`.
fn lr(size: u32, rd: u8, rs1: u8) -> u32 {
    enc_r(0x2f, rd, width(size), rs1, ZERO, 0x0b)
}

/// `sc.w.rl` / `sc.d.rl rd, rs2, (rs1)`: `rd` is 0 if the store was done.
fn sc(size: u32, rd: u8, rs2: u8, rs1: u8) -> u32 {
    enc_r(0x2f, rd, width(size), rs1, rs2, 0x0d)
}

/// `amoswap.aqrl` (1) or `amoadd.aqrl` (0) `rd, rs2, (rs1)`.
fn amo(funct5: u32, size: u32, rd: u8, rs2: u8, rs1: u8) -> u32 {
    enc_r(0x2f, rd, width(size), rs1, rs2, funct5 << 2 | 3)
}

fn add(rd: u8, rs1: u8, rs2: u8) -> u32 {
    enc_r(0x33, rd, 0, rs1, rs2, 0)
}

fn and(rd: u8, rs1: u8, rs2: u8) -> u32 {
    enc_r(0x33, rd, 7, rs1, rs2, 0)
}

fn or(rd: u8, rs1: u8, rs2: u8) -> u32 {
    enc_r(0x33, rd, 6, rs1, rs2, 0)
}

fn sllw(rd: u8, rs1: u8, rs2: u8) -> u32 {
    enc_r(0x3b, rd, 1, rs1, rs2, 0)
}

fn srlw(rd: u8, rs1: u8, rs2: u8) -> u32 {
    enc_r(0x3b, rd, 5, rs1, rs2, 0)
}

fn addi(rd: u8, rs1: u8, imm: i32) -> u32 {
    enc_i(0x13, rd, 0, rs1, imm)
}

/// Clears the bits of `r` above a result of `size` bytes.
fn zext(w: &mut Vec<u32>, r: u8, size: u32) {
    if size < 8 {
        let shift = 64 - 8 * size as i32;
        w.push(enc_i(0x13, r, 1, r, shift)); // slli
        w.push(enc_i(0x13, r, 5, r, shift)); // srli
    }
}

fn function(name: String, words: &[u32], relocs: Vec<CodeReloc>) -> CompiledFunction {
    CompiledFunction {
        name,
        linkage: Linkage::Local,
        code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        relocs,
        align: 4,
    }
}

/// An operation on 1 or 2 bytes, in the aligned word that holds them.
fn narrow(op: Atomic, size: u32) -> Vec<u32> {
    // a0: the address, then that of the word; t0: the place of the value in
    // the word, in bits; t1: the bits of the value in the word, t4 the
    // others; a1, a2: the operands, moved to their place in the word.
    let mut w = vec![
        enc_i(0x13, T0, 7, A0, 3),  // andi t0, a0, 3
        enc_i(0x13, A0, 7, A0, -4), // andi a0, a0, -4
        enc_i(0x13, T0, 1, T0, 3),  // slli t0, t0, 3
    ];
    if size == 1 {
        w.push(addi(T1, ZERO, 255));
    } else {
        w.push(enc_u(0x37, T1, 16)); // lui t1, 16
        w.push(enc_i(0x1b, T1, 0, T1, -1)); // addiw t1, t1, -1
    }
    w.push(sllw(T1, T1, T0));
    w.push(enc_i(0x13, T4, 4, T1, -1)); // xori t4, t1, -1
    w.push(sllw(A1, A1, T0));
    w.push(and(A1, A1, T1));
    match op {
        Atomic::Swap => w.extend([
            lr(4, T2, A0),
            and(T3, T2, T4),
            or(T3, T3, A1),
            sc(4, T5, T3, A0),
            enc_b(1, T5, ZERO, -16), // bnez t5, to lr
            and(T2, T2, T1),
            srlw(A0, T2, T0),
            RET,
        ]),
        Atomic::Add => w.extend([
            lr(4, T2, A0),
            add(T3, T2, A1),
            and(T3, T3, T1),
            and(T6, T2, T4),
            or(T3, T3, T6),
            sc(4, T5, T3, A0),
            enc_b(1, T5, ZERO, -24), // bnez t5, to lr
            and(T2, T2, T1),
            srlw(A0, T2, T0),
            RET,
        ]),
        _ => w.extend([
            sllw(A2, A2, T0),
            and(A2, A2, T1),
            lr(4, T2, A0),
            and(T3, T2, T1),
            enc_b(1, T3, A1, 28), // bne t3, a1, to the failure
            and(T6, T2, T4),
            or(T6, T6, A2),
            sc(4, T5, T6, A0),
            enc_b(1, T5, ZERO, -24), // bnez t5, to lr
            addi(A1, ZERO, 1),
            enc_j(ZERO, 8),
            addi(A1, ZERO, 0),
            srlw(A0, T3, T0),
            RET,
        ]),
    }
    w
}

/// The helper of an atomic operation on `size` bytes (1, 2, 4 or 8), named
/// by [`atomic_name`].
pub fn atomic(op: Atomic, size: u32) -> CompiledFunction {
    assert!(matches!(size, 1 | 2 | 4 | 8) || op == Atomic::Fence, "an atomic operation on {size} bytes");
    let log2 = size.trailing_zeros();
    let words = match op {
        // lbu, lhu, lwu, ld between two barriers.
        Atomic::Load => {
            let f3 = if size == 8 { 3 } else { 4 + log2 };
            vec![FENCE_RW_RW, enc_i(0x03, A0, f3, A0, 0), FENCE_R_RW, RET]
        }
        // sb, sh, sw, sd between two barriers.
        Atomic::Store => vec![FENCE_RW_W, enc_s(0x23, log2, A0, A1, 0), FENCE_RW_RW, RET],
        Atomic::Fence => vec![FENCE_RW_RW, RET],
        Atomic::Swap | Atomic::Add | Atomic::CompareSwap if size < 4 => narrow(op, size),
        Atomic::Swap | Atomic::Add => {
            let mut w = vec![amo((op == Atomic::Swap) as u32, size, T0, A1, A0), addi(A0, T0, 0)];
            zext(&mut w, A0, size);
            w.push(RET);
            w
        }
        Atomic::CompareSwap => {
            let mut w = vec![];
            if size == 4 {
                // `lr.w` extends the sign of what it reads.
                w.push(enc_i(0x1b, A1, 0, A1, 0)); // sext.w a1, a1
            }
            w.extend([
                lr(size, T0, A0),
                enc_b(1, T0, A1, 20), // bne t0, a1, to the failure
                sc(size, T1, A2, A0),
                enc_b(1, T1, ZERO, -12), // bnez t1, to lr
                addi(A1, ZERO, 1),
                enc_j(ZERO, 8),
                addi(A1, ZERO, 0),
                addi(A0, T0, 0),
            ]);
            zext(&mut w, A0, size);
            w.push(RET);
            w
        }
    };
    function(atomic_name(op, size), &words, vec![])
}

/// A function `name() -> ptr` that gives the address, in the running thread,
/// of the thread-local variable `symbol` of the executable being linked (the
/// local-exec model): the thread pointer plus an offset the linker knows.
pub fn tls_address(name: &str, symbol: &str) -> CompiledFunction {
    let reloc = |offset, kind| CodeReloc { offset, kind, symbol: symbol.into(), addend: 0 };
    let words = [
        enc_u(0x37, A0, 0), // lui a0, %tprel_hi(symbol)
        add(A0, A0, TP),
        addi(A0, A0, 0), // addi a0, a0, %tprel_lo(symbol)
        RET,
    ];
    function(name.into(), &words, vec![reloc(0, RelocKind::RvTprelHi20), reloc(8, RelocKind::RvTprelLo12I)])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(f: &CompiledFunction) -> Vec<u32> {
        f.code.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
    }

    /// The words an assembler gives for the same instructions.
    #[test]
    fn encodings() {
        // lr.w.aqrl t0, (a0); sc.w.rl t1, a2, (a0); the same on doublewords
        assert_eq!([lr(4, T0, A0), sc(4, T1, A2, A0)], [0x160522af, 0x1ac5232f]);
        assert_eq!([lr(8, T0, A0), sc(8, T1, A2, A0)], [0x160532af, 0x1ac5332f]);
        // amoswap.w.aqrl t0, a1, (a0); amoadd.d.aqrl t0, a1, (a0)
        assert_eq!([amo(1, 4, T0, A1, A0), amo(0, 8, T0, A1, A0)], [0x0eb522af, 0x06b532af]);
        // sllw t1, t1, t0; srlw a0, t2, t0; and a1, a1, t1; or t3, t3, a1
        assert_eq!([sllw(T1, T1, T0), srlw(A0, T2, T0)], [0x0053133b, 0x0053d53b]);
        assert_eq!([and(A1, A1, T1), or(T3, T3, A1)], [0x0065f5b3, 0x00be6e33]);
        // fence rw, rw; lbu a0, 0(a0); fence r, rw; ret
        assert_eq!(words(&atomic(Atomic::Load, 1)), [0x0330000f, 0x00054503, 0x0230000f, 0x00008067]);
        // fence rw, w; sb a1, 0(a0); fence rw, rw; ret
        assert_eq!(words(&atomic(Atomic::Store, 1)), [0x0310000f, 0x00b50023, 0x0330000f, 0x00008067]);
        // ld a0, 0(a0) and sd a1, 0(a0)
        assert_eq!(words(&atomic(Atomic::Load, 8))[1], 0x00053503);
        assert_eq!(words(&atomic(Atomic::Store, 8))[1], 0x00b53023);
        // amoadd.w.aqrl t0, a1, (a0); mv a0, t0; slli a0, a0, 32; srli a0, a0, 32; ret
        assert_eq!(words(&atomic(Atomic::Add, 4)), [0x06b522af, 0x00028513, 0x02051513, 0x02055513, 0x00008067]);
        // andi t0, a0, 3; andi a0, a0, -4; slli t0, t0, 3; lui t1, 16; addiw t1, t1, -1
        assert_eq!(words(&atomic(Atomic::Swap, 2))[..5], [0x00357293, 0xffc57513, 0x00329293, 0x00010337, 0xfff3031b]);
        // xori t4, t1, -1
        assert_eq!(words(&atomic(Atomic::Swap, 1))[5], 0xfff34e93);
    }

    #[test]
    fn thread_local_address() {
        let f = tls_address("__ryvex_tls_addr.x", "x");
        // lui a0, 0; add a0, a0, tp; addi a0, a0, 0; ret
        assert_eq!(words(&f), [0x00000537, 0x00450533, 0x00050513, 0x00008067]);
        let kinds: Vec<(u32, RelocKind)> = f.relocs.iter().map(|r| (r.offset, r.kind)).collect();
        assert_eq!(kinds, [(0, RelocKind::RvTprelHi20), (8, RelocKind::RvTprelLo12I)]);
        assert!(f.relocs.iter().all(|r| r.symbol == "x"));
    }
}
