//! Small functions written directly in machine code, for what the IR has no
//! instruction for: atomic operations on memory, and the address of a
//! thread-local variable. A frontend adds the ones it calls to the object of
//! its module; they follow ELFv2, use no TOC and only write registers a call
//! may overwrite.
//!
//! The atomic operations are loops of a load that reserves and a conditional
//! store (`lbarx` / `stbcx.` and those of 2, 4 and 8 bytes, which POWER8
//! has), after a `sync` and before a `lwsync`; loads and stores are plain
//! ones between two barriers. All have the ordering of sequential
//! consistency, whatever ordering the program asked for. Operands and
//! results are 64-bit integers; an operation on 1, 2 or 4 bytes reads the low
//! bytes of its operands and clears the bits above its result.
//!
//! As the rest of the backend, each function exists for both byte orders:
//! the one without a parameter is for `ppc64le`.

use crate::inst::{R3, R4, R5, enc_d, enc_x, rldicl, with_offset};
use ryvex_codegen::{CodeReloc, CompiledFunction, RelocKind};
use ryvex_ir::{ByteOrder, Linkage};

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
pub const TP: u8 = 13;
const R9: u8 = 9;
const R10: u8 = 10;

const SYNC: u32 = 0x7c00_04ac;
const LWSYNC: u32 = 0x7c20_04ac;
const BLR: u32 = 0x4e80_0020;
const ADD: u32 = 0x7c00_0214;
const OR: u32 = 0x7c00_0378;
const CMPD: u32 = 0x7c20_0000;
const ADDI: u32 = 0x3800_0000;
const ADDIS: u32 = 0x3c00_0000;
/// `bne cr0`, without its offset.
const BNE: u32 = 0x4082_0000;
const B: u32 = 0x4800_0000;

/// `lbarx`, `lharx`, `lwarx` or `ldarx t, 0, a`: a load that reserves the
/// address; the bits above the value are clear.
fn load_reserve(size: u32, t: u8, a: u8) -> u32 {
    let op = match size {
        1 => 0x7c00_0068,
        2 => 0x7c00_00e8,
        4 => 0x7c00_0028,
        _ => 0x7c00_00a8,
    };
    enc_x(op, t, 0, a)
}

/// `stbcx.`, `sthcx.`, `stwcx.` or `stdcx. s, 0, a`: stores if the
/// reservation still holds, which the bit `eq` of `cr0` then says.
fn store_conditional(size: u32, s: u8, a: u8) -> u32 {
    let op = match size {
        1 => 0x7c00_056d,
        2 => 0x7c00_05ad,
        4 => 0x7c00_012d,
        _ => 0x7c00_01ad,
    };
    enc_x(op, s, 0, a)
}

/// `lbz`, `lhz`, `lwz` or `ld t, 0(a)`.
fn load(size: u32, t: u8, a: u8) -> u32 {
    let op = match size {
        1 => 0x8800_0000,
        2 => 0xa000_0000,
        4 => 0x8000_0000,
        _ => 0xe800_0000,
    };
    enc_d(op, t, a, 0)
}

/// `stb`, `sth`, `stw` or `std s, 0(a)`.
fn store(size: u32, s: u8, a: u8) -> u32 {
    let op = match size {
        1 => 0x9800_0000,
        2 => 0xb000_0000,
        4 => 0x9000_0000,
        _ => 0xf800_0000,
    };
    enc_d(op, s, a, 0)
}

/// `mr a, s`.
fn mr(a: u8, s: u8) -> u32 {
    enc_x(OR, s, a, s)
}

/// `li t, x`.
fn li(t: u8, x: i32) -> u32 {
    enc_d(ADDI, t, 0, x)
}

/// `bne cr0`, to `words` instructions from here.
fn bne(words: i32) -> u32 {
    with_offset(BNE, 4 * words)
}

/// `b`, to `words` instructions from here.
fn b(words: i32) -> u32 {
    with_offset(B, 4 * words)
}

fn function(order: ByteOrder, name: String, words: &[u32], relocs: Vec<CodeReloc>) -> CompiledFunction {
    let mut code = vec![0; 4 * words.len()];
    for (w, bytes) in words.iter().zip(code.chunks_mut(4)) {
        order.write(*w as u64, bytes);
    }
    CompiledFunction { name, linkage: Linkage::Local, code, relocs, align: 4 }
}

/// The helper of an atomic operation on `size` bytes (1, 2, 4 or 8), named
/// by [`atomic_name`].
pub fn atomic(op: Atomic, size: u32) -> CompiledFunction {
    atomic_in(ByteOrder::Little, op, size)
}

/// [`atomic`], for the target of the byte order given.
pub fn atomic_in(order: ByteOrder, op: Atomic, size: u32) -> CompiledFunction {
    assert!(matches!(size, 1 | 2 | 4 | 8) || op == Atomic::Fence, "an atomic operation on {size} bytes");
    // r3: the address; r4, r5: the operands; r9, r10: temporaries.
    let words = match op {
        Atomic::Load => vec![SYNC, load(size, R3, R3), LWSYNC, BLR],
        Atomic::Store => vec![SYNC, store(size, R4, R3), SYNC, BLR],
        Atomic::Fence => vec![SYNC, BLR],
        Atomic::Swap => {
            vec![SYNC, load_reserve(size, R9, R3), store_conditional(size, R4, R3), bne(-2), LWSYNC, mr(R3, R9), BLR]
        }
        Atomic::Add => vec![
            SYNC,
            load_reserve(size, R9, R3),
            enc_x(ADD, R10, R9, R4),
            store_conditional(size, R10, R3),
            bne(-3),
            LWSYNC,
            mr(R3, R9),
            BLR,
        ],
        Atomic::CompareSwap => {
            let mut w = vec![SYNC];
            if size < 8 {
                // The load clears the bits above the value: so here, for
                // the comparison.
                w.push(rldicl(R4, R4, 0, 64 - 8 * size));
            }
            w.extend([
                load_reserve(size, R9, R3),
                enc_x(CMPD, 0, R9, R4),
                bne(5), // to the failure
                store_conditional(size, R5, R3),
                bne(-4),
                li(R4, 1),
                b(2),
                li(R4, 0),
                LWSYNC,
                mr(R3, R9),
                BLR,
            ]);
            w
        }
    };
    function(order, atomic_name(op, size), &words, vec![])
}

/// A function `name() -> ptr` that gives the address, in the running thread,
/// of the thread-local variable `symbol` of the executable being linked (the
/// local-exec model): the thread pointer plus an offset the linker knows.
pub fn tls_address(name: &str, symbol: &str) -> CompiledFunction {
    tls_address_in(ByteOrder::Little, name, symbol)
}

/// [`tls_address`], for the target of the byte order given.
pub fn tls_address_in(order: ByteOrder, name: &str, symbol: &str) -> CompiledFunction {
    let reloc = |offset, kind| CodeReloc { offset, kind, symbol: symbol.into(), addend: 0 };
    let words = [
        enc_d(ADDIS, R3, TP, 0), // addis r3, r13, symbol@tprel@ha
        enc_d(ADDI, R3, R3, 0),  // addi r3, r3, symbol@tprel@l
        BLR,
    ];
    function(order, name.into(), &words, vec![reloc(0, RelocKind::PpcTprel16Ha), reloc(4, RelocKind::PpcTprel16Lo)])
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
        // lwarx 9, 0, 3; stwcx. 5, 0, 3; the same on 8, 1 and 2 bytes
        assert_eq!([load_reserve(4, R9, R3), store_conditional(4, R5, R3)], [0x7d201828, 0x7ca0192d]);
        assert_eq!([load_reserve(8, R9, R3), store_conditional(8, R5, R3)], [0x7d2018a8, 0x7ca019ad]);
        assert_eq!([load_reserve(1, R9, R3), store_conditional(1, R5, R3)], [0x7d201868, 0x7ca01d6d]);
        assert_eq!([load_reserve(2, R9, R3), store_conditional(2, R5, R3)], [0x7d2018e8, 0x7ca01dad]);
        // sync; lwsync; blr
        assert_eq!([SYNC, LWSYNC, BLR], [0x7c0004ac, 0x7c2004ac, 0x4e800020]);
        // sync; lbz 3, 0(3); lwsync; blr
        assert_eq!(words(&atomic(Atomic::Load, 1)), [0x7c0004ac, 0x88630000, 0x7c2004ac, 0x4e800020]);
        // sync; std 4, 0(3); sync; blr
        assert_eq!(words(&atomic(Atomic::Store, 8)), [0x7c0004ac, 0xf8830000, 0x7c0004ac, 0x4e800020]);
    }

    /// The same words in the other order of bytes.
    #[test]
    fn big_endian() {
        let little = atomic(Atomic::CompareSwap, 4);
        let big = atomic_in(ByteOrder::Big, Atomic::CompareSwap, 4);
        let swapped: Vec<u8> = little.code.chunks(4).flat_map(|c| [c[3], c[2], c[1], c[0]]).collect();
        assert_eq!(big.code, swapped);
    }

    #[test]
    fn thread_local_address() {
        let f = tls_address("__ryvex_tls_addr.x", "x");
        // addis 3, 13, 0; addi 3, 3, 0; blr
        assert_eq!(words(&f), [0x3c6d0000, 0x38630000, 0x4e800020]);
        let kinds: Vec<(u32, RelocKind)> = f.relocs.iter().map(|r| (r.offset, r.kind)).collect();
        assert_eq!(kinds, [(0, RelocKind::PpcTprel16Ha), (4, RelocKind::PpcTprel16Lo)]);
        assert!(f.relocs.iter().all(|r| r.symbol == "x"));
    }
}
