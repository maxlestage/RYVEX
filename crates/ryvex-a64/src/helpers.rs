//! Small functions written directly in machine code, for what the IR has no
//! instruction for: atomic operations on memory, and the address of a
//! thread-local variable (in each model of ELF, [`tls_access`]). A frontend adds the ones it calls to the object of
//! its module; they follow AAPCS64 and only write registers a call may
//! overwrite.
//!
//! The atomic operations are the loops of ARMv8.0 (`ldaxr` / `stlxr`), with
//! the ordering of sequential consistency whatever ordering the program asked
//! for. Operands and results are 64-bit integers; an operation on 1, 2 or 4
//! bytes reads the low bytes of its operands and clears the bits above its
//! result.

use crate::inst::{RET, add_imm};
use ryvex_codegen::{CodeReloc, CompiledFunction, RelocKind, aapcs64, tls};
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
        thumb: false,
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

/// A function `name() -> ptr` that gives the address, in the running thread,
/// of the thread-local variable `symbol`, in a model of
/// [`ryvex_codegen::tls`], with the instructions and the relocations of
/// clang: local-exec as [`tls_address`]; initial-exec, the offset read from
/// the global offset table (`adrp`, `ldr` of `:gottprel:`); the dynamic
/// models, the descriptor of the variable (TLSDESC: `adrp`, `ldr`, `add`
/// and `blr` of `:tlsdesc:`, whose function gives the offset in x0). The
/// linker relaxes the last two, as those of clang, when it links an
/// executable.
pub fn tls_access(name: &str, symbol: &str, model: tls::Model) -> CompiledFunction {
    let reloc = |offset, kind| CodeReloc { offset, kind, symbol: symbol.into(), addend: 0 };
    match model {
        tls::Model::LocalExec => tls_address(name, symbol),
        tls::Model::InitialExec => {
            let words = [
                0x9000_0000, // adrp x0, :gottprel:symbol
                0xf940_0000, // ldr x0, [x0, #:gottprel_lo12:symbol]
                MRS_X0_TPIDR_EL0 | 1,
                0x8b00_0020, // add x0, x1, x0
                RET,
            ];
            function(name.into(), &words, vec![reloc(0, RelocKind::A64TlsIePage21), reloc(4, RelocKind::A64TlsIeLo12)])
        }
        tls::Model::GeneralDynamic | tls::Model::LocalDynamic => {
            let words = [
                0xa9bf_7bfd, // stp x29, x30, [sp, #-16]!
                0x9100_03fd, // mov x29, sp
                0x9000_0000, // adrp x0, :tlsdesc:symbol
                0xf940_0001, // ldr x1, [x0, #:tlsdesc_lo12:symbol]
                0x9100_0000, // add x0, x0, #:tlsdesc_lo12:symbol
                0xd63f_0020, // blr x1
                MRS_X0_TPIDR_EL0 | 8,
                0x8b00_0100, // add x0, x8, x0
                0xa8c1_7bfd, // ldp x29, x30, [sp], #16
                RET,
            ];
            let relocs = vec![
                reloc(8, RelocKind::A64TlsDescPage21),
                reloc(12, RelocKind::A64TlsDescLo12),
                reloc(16, RelocKind::A64TlsDescAddLo12),
                reloc(20, RelocKind::A64TlsDescCall),
            ];
            function(name.into(), &words, relocs)
        }
    }
}

/// The same for a variable of Windows: the block of the image among those
/// of the thread (the table at `[x18, #0x58]`, the index `_tls_index`), plus
/// the offset of the variable in it.
pub fn tls_access_windows(name: &str, symbol: &str) -> CompiledFunction {
    let reloc = |offset, kind, symbol: &str| CodeReloc { offset, kind, symbol: symbol.into(), addend: 0 };
    let words = [
        0x9000_0008, // adrp x8, _tls_index
        0x9100_0108, // add x8, x8, #:lo12:_tls_index
        0xb940_0108, // ldr w8, [x8]
        0xf940_2e49, // ldr x9, [x18, #0x58]
        0xf868_7928, // ldr x8, [x9, x8, lsl #3]
        0x9140_0108, // add x8, x8, #:secrel_hi12:symbol, lsl #12
        0x9100_0100, // add x0, x8, #:secrel_lo12:symbol
        RET,
    ];
    let relocs = vec![
        reloc(0, RelocKind::A64AdrPage21, tls::INDEX),
        reloc(4, RelocKind::A64AddLo12, tls::INDEX),
        reloc(20, RelocKind::Tls(tls::Reloc::WinSecRelHi12), symbol),
        reloc(24, RelocKind::Tls(tls::Reloc::WinSecRelLo12), symbol),
    ];
    function(name.into(), &words, relocs)
}

/// The same for a variable of macOS: the first of the words that tell how
/// to reach it is called, with their address in x0; it keeps the other
/// registers.
pub fn tls_access_macos(name: &str, symbol: &str) -> CompiledFunction {
    let reloc = |offset, kind| CodeReloc { offset, kind: RelocKind::Tls(kind), symbol: symbol.into(), addend: 0 };
    let words = [
        0xa9bf_7bfd, // stp x29, x30, [sp, #-16]!
        0x9100_03fd, // mov x29, sp
        0x9000_0000, // adrp x0, symbol@TLVPPAGE
        0xf940_0000, // ldr x0, [x0, symbol@TLVPPAGEOFF]
        0xf940_0008, // ldr x8, [x0]
        0xd63f_0100, // blr x8
        0xa8c1_7bfd, // ldp x29, x30, [sp], #16
        RET,
    ];
    function(name.into(), &words, vec![reloc(8, tls::Reloc::MacPage21), reloc(12, tls::Reloc::MacPageOff12)])
}

/// The canary of the stack protector in the block of the thread, where
/// bionic keeps it (its slot `TLS_SLOT_STACK_GUARD`, 0x28 bytes above
/// `tpidr_el0`), as clang reads it on Android:
/// [`ryvex_codegen::stack_protector::GUARD_FUNCTION`].
pub fn stack_guard() -> CompiledFunction {
    let words = [
        MRS_X0_TPIDR_EL0,
        0xf940_1400, // ldr x0, [x0, #40]
        RET,
    ];
    function(ryvex_codegen::stack_protector::GUARD_FUNCTION.into(), &words, vec![])
}

/// The functions of [`ryvex_codegen::tls`] that `module` calls, for the
/// code compiled on this thread ([`ryvex_codegen::pic`]).
pub fn tls_functions(module: &ryvex_ir::Module) -> Vec<CompiledFunction> {
    tls::needed(module).into_iter().map(|(name, symbol, model)| tls_access(&name, &symbol, model)).collect()
}

/// The same for Windows and macOS, with `access` one of
/// [`tls_access_windows`] and [`tls_access_macos`].
pub fn tls_functions_of(
    module: &ryvex_ir::Module,
    access: fn(&str, &str) -> CompiledFunction,
) -> Vec<CompiledFunction> {
    tls::needed(module).into_iter().map(|(name, symbol, _)| access(&name, &symbol)).collect()
}

/// `movz xd, #imm`.
fn movz(rd: u32, imm: u32) -> u32 {
    0xd280_0000 | (imm & 0xffff) << 5 | rd
}

const SVC_0: u32 = 0xd400_0001;
/// `msr tpidr_el0, x0`.
const MSR_TPIDR_EL0_X0: u32 = 0xd51b_d040;
/// `dmb ishst`: the stores before it are seen before those after it.
const DMB_ISHST: u32 = 0xd503_3abf;

/// A function that makes the system call `nr` with its arguments, which
/// are where the system takes them.
fn syscall(name: &str, nr: u32) -> CompiledFunction {
    function(name.into(), &[movz(8, nr), SVC_0, RET], vec![])
}

/// `__ryvex_thread_spawn(stack_top, entry, arg, tls, ctid)`: `clone`
/// (flags, stack, parent's tid, tls, ctid); the new thread finds the entry
/// and its argument in x9 and x10, which the system call keeps.
fn spawn(name: &str) -> CompiledFunction {
    let flags = ryvex_codegen::threads::CLONE_FLAGS;
    let words = [
        mov(9, 1),  // the entry
        mov(10, 2), // its argument
        mov(1, 0),  // the stack
        movz(2, 0), // no parent's tid
        movz(0, flags & 0xffff),
        0xf2a0_0000 | (flags >> 16) << 5, // movk x0, #(flags >> 16), lsl #16
        movz(8, 220),                     // clone
        SVC_0,
        0xb400_0040, // cbz x0, the new thread (2 instructions further)
        RET,
        // The new thread.
        mov(0, 10),
        movz(29, 0),
        0xd63f_0120, // blr x9
        movz(0, 0),
        movz(8, 93), // exit, of this thread
        SVC_0,
        0xd420_0000, // brk #0
    ];
    function(name.into(), &words, vec![])
}

/// The functions of [`ryvex_codegen::threads`] in the machine code of
/// AArch64 Linux, if `name` is one: the atomic operations are those of
/// [`atomic`], the thread pointer is `tpidr_el0`.
pub fn helper(name: &str) -> Option<CompiledFunction> {
    if name == ryvex_codegen::threads::CAS_16 {
        return Some(cas_16());
    }
    if let Some((op, size)) = ryvex_codegen::threads::atomic_of_name(name) {
        let op = *Atomic::ALL.iter().find(|a| a.name() == op)?;
        return Some(atomic(op, size));
    }
    if let Some((op, option)) = ryvex_codegen::threads::barrier_of_name(name) {
        let word = match op {
            "dsb" => 0xd503_309f,
            "dmb" => 0xd503_30bf,
            "isb" => 0xd503_30df,
            _ => return None,
        };
        return Some(function(name.into(), &[word | option << 8, RET], vec![]));
    }
    Some(match name.strip_prefix("__ryvex_thread_")? {
        "self" => function(name.into(), &[MRS_X0_TPIDR_EL0, RET], vec![]),
        "set_self" => function(name.into(), &[MSR_TPIDR_EL0_X0, movz(0, 0), RET], vec![]),
        "spawn" => spawn(name),
        "futex" => syscall(name, 98),
        "map" => {
            // mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0)
            let words = [
                mov(1, 0),
                movz(0, 0),
                movz(2, 3),
                movz(3, 0x4022),
                0x9280_0004, // movn x4, #0: -1
                movz(5, 0),
                movz(8, 222),
                SVC_0,
                RET,
            ];
            function(name.into(), &words, vec![])
        }
        "protect" => syscall(name, 226),
        "yield" => syscall(name, 124),
        "affinity" => syscall(name, 123),
        "publish" => function(name.into(), &[DMB_ISHST, RET], vec![]),
        _ => return None,
    })
}

/// `__ryvex_aapcs64_call(function, image)`: calls `function` with the
/// argument registers of AAPCS64 and the words of its stack as `image`
/// has them ([`ryvex_codegen::aapcs64`]): x0 to x8, the whole 128 bits of q0
/// to q7, then the stack. What the function returns is written back into
/// the image: x0 and x1 at its start, q0 to q3 in their own places. That is how a
/// frontend passes a 128-bit float whole in a vector register, which the IR
/// does not say of a call (the `long double` of C on Linux).
pub fn aapcs64_call() -> CompiledFunction {
    let words = [
        0xa9be_7bfd, // stp x29, x30, [sp, #-32]!
        0x9100_03fd, // mov x29, sp
        0xf900_0bf3, // str x19, [sp, #16]
        mov(19, 1),  // the image
        mov(16, 0),  // the function
        0xf940_2669, // ldr x9, [x19, #72]: the bytes of the stack
        0xcb29_63ff, // sub sp, sp, x9
        0x9103_426a, // add x10, x19, #208
        movz(11, 0),
        // The words of the stack, 8 bytes at a time.
        0xeb09_017f, // cmp x11, x9
        0x5400_00a2, // b.hs 5 instructions further
        0xf86b_694c, // ldr x12, [x10, x11]
        0xf82b_6bec, // str x12, [sp, x11]
        0x9100_216b, // add x11, x11, #8
        0x17ff_fffb, // b 5 instructions back
        0xad42_8660, // ldp q0, q1, [x19, #80]
        0xad43_8e62, // ldp q2, q3, [x19, #112]
        0xad44_9664, // ldp q4, q5, [x19, #144]
        0xad45_9e66, // ldp q6, q7, [x19, #176]
        0xa940_0660, // ldp x0, x1, [x19]
        0xa941_0e62, // ldp x2, x3, [x19, #16]
        0xa942_1664, // ldp x4, x5, [x19, #32]
        0xa943_1e66, // ldp x6, x7, [x19, #48]
        0xf940_2268, // ldr x8, [x19, #64]
        0xd63f_0200, // blr x16
        0x9100_03bf, // mov sp, x29
        0xa900_0660, // stp x0, x1, [x19]
        0xad02_8660, // stp q0, q1, [x19, #80]
        0xad03_8e62, // stp q2, q3, [x19, #112]
        0xf940_0bf3, // ldr x19, [sp, #16]
        0xa8c2_7bfd, // ldp x29, x30, [sp], #32
        RET,
    ];
    function(aapcs64::CALL.into(), &words, vec![])
}

/// Whether a function of `module` calls [`aapcs64_call`] and the module
/// does not define it: the object then gets it.
pub fn needs_aapcs64_call(module: &ryvex_ir::Module) -> bool {
    !module.defines(aapcs64::CALL)
        && module.functions.iter().any(|f| {
            f.blocks
                .iter()
                .flat_map(|b| &b.insts)
                .any(|&v| matches!(f.inst(v), ryvex_ir::Inst::Call(name, ..) if name == aapcs64::CALL))
        })
}

/// [`ryvex_codegen::threads::CAS_16`]: the address, the two halves expected
/// and the two new ones in x0 to x4, the old ones in x0 and x1. The pair
/// read is that of one moment only if a store of the same exclusive access
/// succeeds: what it read is written back where it is not the one expected.
fn cas_16() -> CompiledFunction {
    let words = [
        0xc87f_9805, // again: ldaxp x5, x6, [x0]
        0xeb01_00bf, // cmp x5, x1
        0xfa42_00c0, // ccmp x6, x2, #0, eq
        0x5400_0081, // b.ne other
        0xc827_9003, // stlxp w7, x3, x4, [x0]
        0x35ff_ff67, // cbnz w7, again
        0x1400_0003, // b done
        0xc827_9805, // other: stlxp w7, x5, x6, [x0]
        0x35ff_ff07, // cbnz w7, again
        0xaa05_03e0, // done: mov x0, x5
        0xaa06_03e1, // mov x1, x6
        RET,
    ];
    function(ryvex_codegen::threads::CAS_16.into(), &words, vec![])
}

/// The atomic operations `module` calls ([`ryvex_codegen::threads::atomics`]),
/// which its object gets.
pub fn atomics(module: &ryvex_ir::Module) -> Vec<CompiledFunction> {
    ryvex_codegen::atomics::left(module, ryvex_codegen::Arch::Aarch64).iter().filter_map(|name| helper(name)).collect()
}

/// Adds to `obj` the functions of [`ryvex_codegen::threads`] that
/// `module` calls and that it does not hold yet.
pub fn add_needed(module: &ryvex_ir::Module, obj: &mut ryvex_codegen::Object) -> ryvex_codegen::Result<()> {
    for name in ryvex_codegen::atomics::needed(module, ryvex_codegen::Arch::Aarch64) {
        if obj.functions.iter().any(|f| f.name == name) {
            continue;
        }
        let f = helper(&name).ok_or_else(|| ryvex_codegen::Error(format!("{name} is not a function RYVEX knows")))?;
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

    #[test]
    fn barriers() {
        let w = |name: &str| words(&helper(name).unwrap())[0];
        // isb; dmb ish; dmb ishst; dsb sy; dsb oshld
        assert_eq!(w("__ryvex_barrier_isb_15"), 0xd503_3fdf);
        assert_eq!(w("__ryvex_barrier_dmb_11"), 0xd503_3bbf);
        assert_eq!(w("__ryvex_barrier_dmb_10"), DMB_ISHST);
        assert_eq!(w("__ryvex_barrier_dsb_15"), 0xd503_3f9f);
        assert_eq!(w("__ryvex_barrier_dsb_1"), 0xd503_319f);
        assert!(helper("__ryvex_barrier_dbar_0").is_none());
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
        // The branches of the operation on 16 bytes, which `-O2` programs
        // under QEMU run too: `again` from both stores.
        assert_eq!((words(&cas_16())[5], words(&cas_16())[8]), (0x35ffff67, 0x35ffff07));
    }

    #[test]
    fn threads() {
        let w = |name: &str| words(&helper(name).unwrap());
        assert_eq!(w("__ryvex_thread_self"), [0xd53bd040, RET]);
        // msr tpidr_el0, x0; mov x0, #0
        assert_eq!(w("__ryvex_thread_set_self"), [0xd51bd040, 0xd2800000, RET]);
        // mov x8, #98; svc #0
        assert_eq!(w("__ryvex_thread_futex"), [0xd2800c48, 0xd4000001, RET]);
        // mov x3, #0x4022; mov x8, #222
        assert_eq!(w("__ryvex_thread_map")[3], 0xd2880443);
        assert_eq!(w("__ryvex_thread_map")[6], 0xd2801bc8);
        let spawn = w("__ryvex_thread_spawn");
        // mov x0, #0xf00; movk x0, #0x2d, lsl #16; mov x8, #220
        assert_eq!(spawn[4..7], [0xd281e000, 0xf2a005a0, 0xd2801b88]);
        assert_eq!(w("__ryvex_atomic_cas_8"), words(&atomic(Atomic::CompareSwap, 8)));
        assert!(helper("__ryvex_thread_other").is_none());
    }

    /// The words an assembler gives for the same instructions, and the
    /// places of the image.
    #[test]
    fn the_call_with_an_image() {
        let w = words(&aapcs64_call());
        // mov x19, x1; mov x16, x0; mov x11, #0
        assert_eq!((w[3], w[4], w[8]), (0xaa0103f3, 0xaa0003f0, 0xd280000b));
        assert_eq!(*w.last().unwrap(), RET);
        // The places the instructions read.
        assert_eq!((aapcs64::X8, aapcs64::STACK_BYTES, aapcs64::Q, aapcs64::STACK), (64, 72, 80, 208));
        let m = ryvex_ir::parse::module(
            "fn @f(ptr, ptr) {\nb0:\n  v0:ptr = param 0\n  v1:ptr = param 1\n  call @__ryvex_aapcs64_call(v0, v1)\n  ret\n}",
        )
        .unwrap();
        assert!(needs_aapcs64_call(&m));
        assert!(!needs_aapcs64_call(&ryvex_ir::parse::module("fn @g() {\nb0:\n  ret\n}").unwrap()));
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

    /// The instructions of clang for the other models.
    #[test]
    fn thread_local_address_in_each_model() {
        use RelocKind::*;
        assert_eq!(tls_access("a", "x", tls::Model::LocalExec), tls_address("a", "x"));
        let f = tls_access("a", "x", tls::Model::InitialExec);
        assert_eq!(words(&f), [0x90000000, 0xf9400000, 0xd53bd041, 0x8b000020, RET]);
        let kinds: Vec<(u32, RelocKind)> = f.relocs.iter().map(|r| (r.offset, r.kind)).collect();
        assert_eq!(kinds, [(0, A64TlsIePage21), (4, A64TlsIeLo12)]);
        for model in [tls::Model::GeneralDynamic, tls::Model::LocalDynamic] {
            let f = tls_access("a", "x", model);
            let want = [0xa9bf7bfd, 0x910003fd, 0x90000000, 0xf9400001, 0x91000000, 0xd63f0020, 0xd53bd048, 0x8b000100];
            assert_eq!(words(&f), [want.as_slice(), &[0xa8c17bfd, RET]].concat());
            let kinds: Vec<(u32, RelocKind)> = f.relocs.iter().map(|r| (r.offset, r.kind)).collect();
            assert_eq!(
                kinds,
                [(8, A64TlsDescPage21), (12, A64TlsDescLo12), (16, A64TlsDescAddLo12), (20, A64TlsDescCall)]
            );
            assert!(f.relocs.iter().all(|r| r.symbol == "x" && r.addend == 0));
        }
    }
    /// The accesses of Windows and of macOS.
    #[test]
    fn thread_local_address_of_windows_and_macos() {
        let kinds =
            |f: &CompiledFunction| -> Vec<(u32, RelocKind)> { f.relocs.iter().map(|r| (r.offset, r.kind)).collect() };
        use ryvex_codegen::tls::Reloc::*;
        let f = tls_access_windows("a", "x");
        assert_eq!(
            kinds(&f),
            [
                (0, RelocKind::A64AdrPage21),
                (4, RelocKind::A64AddLo12),
                (20, RelocKind::Tls(WinSecRelHi12)),
                (24, RelocKind::Tls(WinSecRelLo12))
            ]
        );
        let f = tls_access_macos("a", "x");
        assert_eq!(kinds(&f), [(8, RelocKind::Tls(MacPage21)), (12, RelocKind::Tls(MacPageOff12))]);
        assert_eq!(f.code.len(), 32);
    }
}
