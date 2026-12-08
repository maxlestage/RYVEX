//! Small functions written directly in machine code, for what the IR has no
//! instruction for: atomic operations on memory, and the address of a
//! thread-local variable. A frontend adds the ones it calls to the object of
//! its module; they follow AAPCS64 and only write registers a call may
//! overwrite.
//!
//! The atomic operations are the loops of ARMv8.0 (`ldaxr` / `stlxr`), with
//! the ordering of sequential consistency whatever ordering the program asked
//! for. Operands and results are 64-bit integers; an operation on 1, 2 or 4
//! bytes reads the low bytes of its operands and clears the bits above its
//! result.

use crate::inst::{RET, add_imm};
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

/// The size field of the exclusive and ordered loads and stores.
fn size_bits(size: u32) -> u32 {
    size.trailing_zeros() << 30
}

/// `ldar rt, [rn]`: a load that later ordered stores cannot overtake.
fn ldar(size: u32, rt: u32, rn: u32) -> u32 {
    size_bits(size) | 0x08df_fc00 | rn << 5 | rt
}

/// `stlr rt, [rn]`.
fn stlr(size: u32, rt: u32, rn: u32) -> u32 {
    size_bits(size) | 0x089f_fc00 | rn << 5 | rt
}

/// `ldaxr rt, [rn]`: the load of an exclusive pair.
fn ldaxr(size: u32, rt: u32, rn: u32) -> u32 {
    size_bits(size) | 0x085f_fc00 | rn << 5 | rt
}

/// `stlxr ws, rt, [rn]`: `ws` is 0 if the store was done.
fn stlxr(size: u32, rs: u32, rt: u32, rn: u32) -> u32 {
    size_bits(size) | 0x0800_fc00 | rs << 16 | rn << 5 | rt
}

/// `cbnz wt`, `words` instructions from here.
fn cbnz(rt: u32, words: i32) -> u32 {
    0x3500_0000 | ((words as u32) & 0x7_ffff) << 5 | rt
}

/// `mov xd, xm`.
fn mov(rd: u32, rm: u32) -> u32 {
    0xaa00_03e0 | rm << 16 | rd
}

const DMB_ISH: u32 = 0xd503_3bbf;
const CLREX: u32 = 0xd503_3f5f;
/// `mrs x0, tpidr_el0`: the thread pointer.
const MRS_X0_TPIDR_EL0: u32 = 0xd53b_d040;

fn function(name: String, words: &[u32], relocs: Vec<CodeReloc>) -> CompiledFunction {
    CompiledFunction {
        name,
        linkage: Linkage::Local,
        code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        relocs,
        align: 16,
    }
}

/// The helper of an atomic operation on `size` bytes (1, 2, 4 or 8), named
/// by [`atomic_name`].
pub fn atomic(op: Atomic, size: u32) -> CompiledFunction {
    assert!(matches!(size, 1 | 2 | 4 | 8) || op == Atomic::Fence, "an atomic operation on {size} bytes");
    // x0: the address; x1, x2: the operands; x9, x10, w11: temporaries.
    let words = match op {
        Atomic::Load => vec![ldar(size, 0, 0), RET],
        Atomic::Store => vec![stlr(size, 1, 0), RET],
        Atomic::Swap => vec![ldaxr(size, 9, 0), stlxr(size, 11, 1, 0), cbnz(11, -2), mov(0, 9), RET],
        Atomic::Add => vec![
            ldaxr(size, 9, 0),
            0x8b01_012a, // add x10, x9, x1
            stlxr(size, 11, 10, 0),
            cbnz(11, -3),
            mov(0, 9),
            RET,
        ],
        Atomic::CompareSwap => {
            let mut w = vec![];
            // The expected value, cut to the size of the operation.
            match size {
                1 => w.push(0x9240_1c21), // and x1, x1, #0xff
                2 => w.push(0x9240_3c21), // and x1, x1, #0xffff
                4 => w.push(0x2a01_03e1), // mov w1, w1
                _ => {}
            }
            w.extend([
                ldaxr(size, 9, 0),
                0xeb01_013f, // cmp x9, x1
                0x5400_00c1, // b.ne 6 instructions further
                stlxr(size, 11, 2, 0),
                cbnz(11, -4),
                mov(0, 9),
                0xd280_0021, // mov x1, #1
                RET,
                CLREX,
                mov(0, 9),
                0xd280_0001, // mov x1, #0
                RET,
            ]);
            w
        }
        Atomic::Fence => vec![DMB_ISH, RET],
    };
    function(atomic_name(op, size), &words, vec![])
}

/// A function `name() -> ptr` that gives the address, in the running thread,
/// of the thread-local variable `symbol` of the executable being linked (the
/// local-exec model): the thread pointer plus an offset the linker knows.
pub fn tls_address(name: &str, symbol: &str) -> CompiledFunction {
    let reloc = |offset, kind| CodeReloc { offset, kind, symbol: symbol.into(), addend: 0 };
    let words = [
        MRS_X0_TPIDR_EL0,
        add_imm(true, false, 0, 0, 0, true), // add x0, x0, #:tprel_hi12:symbol, lsl #12
        add_imm(true, false, 0, 0, 0, false), // add x0, x0, #:tprel_lo12_nc:symbol
        RET,
    ];
    function(name.into(), &words, vec![reloc(4, RelocKind::A64TlsLeHi12), reloc(8, RelocKind::A64TlsLeLo12)])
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
        // ldarb w0, [x0]; ldar x0, [x0]
        assert_eq!(words(&atomic(Atomic::Load, 1)), [0x08dffc00, RET]);
        assert_eq!(words(&atomic(Atomic::Load, 8)), [0xc8dffc00, RET]);
        // stlrh w1, [x0]; stlr w1, [x0]
        assert_eq!(words(&atomic(Atomic::Store, 2)), [0x489ffc01, RET]);
        assert_eq!(words(&atomic(Atomic::Store, 4)), [0x889ffc01, RET]);
        // ldaxr w9, [x0]; stlxr w11, w1, [x0]; cbnz w11, -8; mov x0, x9
        assert_eq!(words(&atomic(Atomic::Swap, 4)), [0x885ffc09, 0x880bfc01, 0x35ffffcb, 0xaa0903e0, RET]);
        // ldaxr x9, [x0]; add x10, x9, x1; stlxr w11, x10, [x0]; cbnz w11, -12
        assert_eq!(words(&atomic(Atomic::Add, 8))[..4], [0xc85ffc09, 0x8b01012a, 0xc80bfc0a, 0x35ffffab]);
        // ldaxrb w9, [x0]; ...; stlxrb w11, w2, [x0]
        let cas = words(&atomic(Atomic::CompareSwap, 1));
        assert_eq!(cas[..5], [0x92401c21, 0x085ffc09, 0xeb01013f, 0x540000c1, 0x080bfc02]);
        // The branch of a failed comparison lands on `clrex`.
        assert_eq!(cas[3 + 6], CLREX);
        assert_eq!(words(&atomic(Atomic::Fence, 0)), [0xd5033bbf, RET]);
    }

    #[test]
    fn thread_local_address() {
        let f = tls_address("__ryvex_tls_addr.x", "x");
        // mrs x0, tpidr_el0; add x0, x0, #0, lsl #12; add x0, x0, #0; ret
        assert_eq!(words(&f), [0xd53bd040, 0x91400000, 0x91000000, RET]);
        let kinds: Vec<(u32, RelocKind)> = f.relocs.iter().map(|r| (r.offset, r.kind)).collect();
        assert_eq!(kinds, [(4, RelocKind::A64TlsLeHi12), (8, RelocKind::A64TlsLeLo12)]);
        assert!(f.relocs.iter().all(|r| r.symbol == "x"));
    }
}
