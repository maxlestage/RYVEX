//! Small functions written directly in machine code, for what the IR has no
//! instruction for: atomic operations on memory, and the address of a
//! thread-local variable (in each model of ELF, [`tls_access`]). A frontend
//! adds the ones it calls to the object of its module; they follow ELFv2 and
//! only write registers a call may overwrite: r2 among them, for the models
//! of thread-local variables that read the TOC, the others using none.
//!
//! The atomic operations are loops of a load that reserves and a conditional
//! store (`lbarx` / `stbcx.` and those of 2, 4 and 8 bytes, which POWER8
//! has), after a `sync` and before a `lwsync`; loads and stores are plain
//! ones between two barriers. All have the ordering of sequential
//! consistency, whatever ordering the program asked for. Operands and
//! results are 64-bit integers; an operation on 1, 2 or 4 bytes reads the low
//! bytes of its operands and clears the bits above its result.
//!
//! [`helper`] gives these, and the other functions of
//! [`ryvex_codegen::threads`] a module that starts threads calls: the
//! thread pointer is `r13`, the system calls those of PowerPC64 Linux,
//! whose errors come back with the summary overflow bit of `cr0` and are
//! made negative here. [`crate::compile_executable`] and
//! [`crate::compile_executable_in`] add those the module calls, for
//! `ppc64le` and for big-endian `ppc64` (ELFv2, whose executables RYVEX
//! links; ELFv1 objects have no threads).
//!
//! As the rest of the backend, each function exists for both byte orders:
//! the one without a parameter is for `ppc64le`.

use crate::inst::{Abi, R3, R4, R5, enc_d, enc_x, rldicl, with_offset};
use ryvex_codegen::{CodeReloc, CompiledFunction, RelocKind, tls};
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
    CompiledFunction { name, linkage: Linkage::Local, code, relocs, align: 4, thumb: false }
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

/// `mflr` and `mtlr` of r0, `bcl 20, 31, .+4`, `bl`, `nop`.
const MFLR: u32 = 0x7c08_02a6;
const MTLR_R0: u32 = 0x7c08_03a6;
const BCL_NEXT: u32 = 0x429f_0005;
const BL: u32 = 0x4800_0001;
const NOP: u32 = 0x6000_0000;
/// The TOC pointer, and the stack pointer.
const TOC: u8 = 2;
const SP: u8 = 1;

/// A function `name() -> ptr` that gives the address, in the running thread,
/// of the thread-local variable `symbol`, in a model of
/// [`ryvex_codegen::tls`], with the instructions and the relocations of
/// clang, which the linker relaxes: local-exec as [`tls_address`];
/// initial-exec, the offset read from the global offset table; the dynamic
/// models, the entries of the table that describe the variable, or the
/// block of its module, given to `__tls_get_addr`, and for local-dynamic the
/// offset in the block added.
///
/// These read r2, which holds the TOC pointer at the entry in ELFv1, and
/// which the function computes in ELFv2 from its own address: the callers
/// keep nothing there (see [`crate::Ppc64`]).
pub fn tls_access(order: ByteOrder, abi: Abi, name: &str, symbol: &str, model: tls::Model) -> CompiledFunction {
    use tls::Reloc::*;
    if model == tls::Model::LocalExec {
        return tls_address_in(order, name, symbol);
    }
    let mut words: Vec<u32> = vec![];
    let mut relocs: Vec<CodeReloc> = vec![];
    let mut word = |w: u32, kinds: &[(RelocKind, &str, i64)]| {
        let offset = 4 * words.len() as u32;
        relocs.extend(kinds.iter().map(|&(kind, symbol, addend)| CodeReloc {
            offset,
            kind,
            symbol: symbol.into(),
            addend,
        }));
        words.push(w);
    };
    let of = |r: tls::Reloc| (RelocKind::Tls(r), symbol, 0);
    // The return address: in r0 while the link register gives the place.
    if abi == Abi::Elfv2 || model != tls::Model::InitialExec {
        word(MFLR, &[]);
    }
    if abi == Abi::Elfv2 {
        let toc = ryvex_codegen::elf::TOC_BASE;
        word(BCL_NEXT, &[]);
        word(MFLR | (TOC as u32) << 21, &[]);
        word(enc_d(ADDIS, TOC, TOC, 0), &[(RelocKind::PpcRel16Ha, toc, 4)]);
        word(enc_d(ADDI, TOC, TOC, 0), &[(RelocKind::PpcRel16Lo, toc, 8)]);
    }
    if model == tls::Model::InitialExec {
        if abi == Abi::Elfv2 {
            word(MTLR_R0, &[]);
        }
        word(enc_d(ADDIS, R3, TOC, 0), &[of(PpcIeHa)]);
        word(ld(R3, R3, 0), &[of(PpcIeLo)]);
        word(enc_x(ADD, R3, R3, TP), &[of(PpcTls)]);
        word(BLR, &[]);
        return function(order, name.into(), &words, relocs);
    }
    // The header of a frame and, in ELFv1, the place of eight arguments.
    let frame = if abi == Abi::Elfv2 { 32 } else { 112 };
    let (high, low, call) = match model {
        tls::Model::LocalDynamic => (PpcLdHa, PpcLdLo, PpcLdCall),
        _ => (PpcGdHa, PpcGdLo, PpcGdCall),
    };
    word(std(0, SP, 16), &[]);
    word(std(SP, SP, -frame) | 1, &[]); // stdu
    word(enc_d(ADDIS, R3, TOC, 0), &[of(high)]);
    word(enc_d(ADDI, R3, R3, 0), &[of(low)]);
    word(BL, &[of(call), (RelocKind::Tls(PpcCall), "__tls_get_addr", 0)]);
    word(NOP, &[]);
    if model == tls::Model::LocalDynamic {
        word(enc_d(ADDIS, R3, R3, 0), &[of(PpcDtprelHa)]);
        word(enc_d(ADDI, R3, R3, 0), &[of(PpcDtprelLo)]);
    }
    word(enc_d(ADDI, SP, SP, frame), &[]);
    word(ld(0, SP, 16), &[]);
    word(MTLR_R0, &[]);
    word(BLR, &[]);
    function(order, name.into(), &words, relocs)
}

/// The functions of [`ryvex_codegen::tls`] that `module` calls, for the
/// code compiled on this thread ([`ryvex_codegen::pic`]).
pub fn tls_functions(order: ByteOrder, abi: Abi, module: &ryvex_ir::Module) -> Vec<CompiledFunction> {
    let needed = tls::needed(module).into_iter();
    needed.map(|(name, symbol, model)| tls_access(order, abi, &name, &symbol, model)).collect()
}

const SC: u32 = 0x4400_0002;
const TRAP: u32 = 0x7fe0_0008;
const MTCTR_R12: u32 = 0x7d89_03a6;
const BCTRL: u32 = 0x4e80_0421;
/// `neg r3, r3`.
const NEG_R3: u32 = 0x7c63_00d0;
/// `bns cr0`, without its offset: the system call did not fail.
const BNS: u32 = 0x4083_0000;

/// `std s, d(a)`.
fn std(s: u8, a: u8, d: i32) -> u32 {
    enc_d(0xf800_0000, s, a, d)
}

/// `ld t, d(a)`.
fn ld(t: u8, a: u8, d: i32) -> u32 {
    enc_d(0xe800_0000, t, a, d)
}

/// The system call `nr`, with its arguments where the system takes them:
/// an error comes as its positive number, with the summary overflow bit
/// of `cr0`, and is given back negative.
fn syscall_words(nr: i32) -> [u32; 5] {
    [li(0, nr), SC, with_offset(BNS, 8), NEG_R3, BLR]
}

/// The bytes of the new thread's first frame: the header of ELFv2, the
/// place of the eight arguments its callee may save, and the entry and
/// its argument above them, at the top of the stack.
const FIRST_FRAME: i32 = 112;

/// `__ryvex_thread_spawn(stack_top, entry, arg, tls, ctid)`: `clone`
/// (flags, stack, parent's tid, tls, ctid). The entry and its argument
/// are written at the top of the new stack, below which a first frame
/// starts, without a frame before it; the new thread takes them from
/// there and calls the entry as a function pointer is called (`r12` and
/// `ctr`).
fn spawn_words() -> Vec<u32> {
    let flags = ryvex_codegen::threads::CLONE_FLAGS;
    vec![
        std(R4, R3, -16), // the entry
        std(R5, R3, -8),  // its argument
        enc_d(ADDI, R9, R3, -FIRST_FRAME),
        li(0, 0),
        std(0, R9, 0), // no frame before
        mr(R4, R9),
        enc_d(ADDIS, R3, 0, (flags >> 16) as i32),           // lis r3, flags@h
        enc_d(0x6000_0000, R3, R3, (flags & 0xffff) as i32), // ori r3, r3, flags@l
        li(R5, 0),                                           // no parent's tid
        li(0, 120),                                          // clone
        SC,
        with_offset(BNS, 12),
        NEG_R3,
        BLR,
        0x2c23_0000, // cmpdi r3, 0
        0x4182_0008, // beq, the new thread
        BLR,
        // The new thread, on its stack.
        ld(12, 1, FIRST_FRAME - 16),
        ld(R3, 1, FIRST_FRAME - 8),
        MTCTR_R12,
        BCTRL,
        li(R3, 0),
        li(0, 1), // exit, of this thread
        SC,
        TRAP,
    ]
}

/// The functions of [`ryvex_codegen::threads`] in the machine code of
/// PowerPC64 LE Linux, if `name` is one: the atomic operations are those
/// of [`atomic`], the thread pointer is `r13`.
pub fn helper(name: &str) -> Option<CompiledFunction> {
    helper_in(ByteOrder::Little, name)
}

/// [`helper`], for the target of the byte order given.
pub fn helper_in(order: ByteOrder, name: &str) -> Option<CompiledFunction> {
    if let Some((op, size)) = ryvex_codegen::threads::atomic_of_name(name) {
        let op = *Atomic::ALL.iter().find(|a| a.name() == op)?;
        return Some(atomic_in(order, op, size));
    }
    let words = match name.strip_prefix("__ryvex_thread_")? {
        "self" => vec![mr(R3, TP), BLR],
        "set_self" => vec![mr(TP, R3), li(R3, 0), BLR],
        "spawn" => spawn_words(),
        "futex" => syscall_words(221).to_vec(),
        "map" => {
            // mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0),
            // MAP_NORESERVE being 0x40 on PowerPC.
            let mut w = vec![mr(R4, R3), li(R3, 0), li(R5, 3), li(6, 0x62), li(7, -1), li(8, 0)];
            w.extend(syscall_words(90));
            w
        }
        "protect" => syscall_words(125).to_vec(),
        "yield" => syscall_words(158).to_vec(),
        "affinity" => syscall_words(223).to_vec(),
        // The stores before it are seen before those after it.
        "publish" => vec![LWSYNC, BLR],
        _ => return None,
    };
    Some(function(order, name.into(), &words, vec![]))
}

/// The atomic operations `module` calls ([`ryvex_codegen::threads::atomics`]),
/// which its object gets, for the target of the byte order given.
pub fn atomics(order: ByteOrder, module: &ryvex_ir::Module) -> Vec<CompiledFunction> {
    ryvex_codegen::threads::atomics(module).iter().filter_map(|name| helper_in(order, name)).collect()
}

/// Adds to `obj` the functions of [`ryvex_codegen::threads`] that
/// `module` calls and that it does not hold yet, for the target of the
/// byte order given.
pub fn add_needed(
    order: ByteOrder,
    module: &ryvex_ir::Module,
    obj: &mut ryvex_codegen::Object,
) -> ryvex_codegen::Result<()> {
    for name in ryvex_codegen::threads::needed(module) {
        if obj.functions.iter().any(|f| f.name == name) {
            continue;
        }
        let f = helper_in(order, &name)
            .ok_or_else(|| ryvex_codegen::Error(format!("{name} is not a function RYVEX knows")))?;
        obj.functions.push(f);
    }
    Ok(())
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

    /// The words an assembler gives for the functions of threads.
    #[test]
    fn threads() {
        let w = |name: &str| words(&helper(name).unwrap());
        // mr 3, 13; mr 13, 3; li 3, 0
        assert_eq!(w("__ryvex_thread_self"), [0x7da36b78, BLR]);
        assert_eq!(w("__ryvex_thread_set_self"), [0x7c6d1b78, 0x38600000, BLR]);
        // li 0, 221; sc; bns 0, 8; neg 3, 3
        assert_eq!(w("__ryvex_thread_futex"), [0x380000dd, 0x44000002, 0x40830008, 0x7c6300d0, BLR]);
        // mr 4, 3; li 3, 0; li 5, 3; li 6, 0x62; li 7, -1; li 8, 0; li 0, 90
        assert_eq!(
            w("__ryvex_thread_map")[..7],
            [0x7c641b78, 0x38600000, 0x38a00003, 0x38c00062, 0x38e0ffff, 0x39000000, 0x3800005a]
        );
        assert_eq!(w("__ryvex_thread_publish"), [0x7c2004ac, BLR]);
        assert_eq!(
            w("__ryvex_thread_spawn"),
            [
                0xf883fff0, // std 4, -16(3)
                0xf8a3fff8, // std 5, -8(3)
                0x3923ff90, // addi 9, 3, -112
                0x38000000, // li 0, 0
                0xf8090000, // std 0, 0(9)
                0x7d244b78, // mr 4, 9
                0x3c60002d, // lis 3, 0x2d
                0x60630f00, // ori 3, 3, 0xf00
                0x38a00000, // li 5, 0
                0x38000078, // li 0, 120
                0x44000002, // sc
                0x4083000c, // bns 0, 12
                0x7c6300d0, // neg 3, 3
                BLR, 0x2c230000, // cmpdi 3, 0
                0x41820008, // beq 0, 8
                BLR, 0xe9810060, // ld 12, 96(1)
                0xe8610068, // ld 3, 104(1)
                0x7d8903a6, // mtctr 12
                0x4e800421, // bctrl
                0x38600000, // li 3, 0
                0x38000001, // li 0, 1
                0x44000002, // sc
                0x7fe00008, // trap
            ]
        );
        assert_eq!(w("__ryvex_atomic_cas_8"), words(&atomic(Atomic::CompareSwap, 8)));
        assert!(helper("__ryvex_thread_other").is_none());
        let big = helper_in(ByteOrder::Big, "__ryvex_thread_spawn").unwrap();
        let swapped: Vec<u8> =
            helper("__ryvex_thread_spawn").unwrap().code.chunks(4).flat_map(|c| [c[3], c[2], c[1], c[0]]).collect();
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
