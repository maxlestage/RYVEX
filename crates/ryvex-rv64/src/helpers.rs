//! Small functions written directly in machine code, for what the IR has no
//! instruction for: atomic operations on memory, and the address of a
//! thread-local variable (in each model of ELF, [`tls_access`]). A frontend adds the ones it calls to the object of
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
//!
//! [`helper`] gives these, and the other functions of
//! [`ryvex_codegen::threads`] a module that starts threads calls:
//! the thread pointer is `tp`, the system calls those of RISC-V 64 Linux
//! (`clone` takes `tls` before `ctid`); [`crate::compile_executable`]
//! adds those the module calls.

use crate::inst::*;
use ryvex_codegen::{CodeReloc, CompiledFunction, RelocKind, tls};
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
        thumb: false,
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

/// A function `name() -> ptr` that gives the address, in the running thread,
/// of the thread-local variable `symbol`, in a model of
/// [`ryvex_codegen::tls`], with the instructions and the relocations of
/// clang: local-exec as [`tls_address`]; initial-exec, the offset read from
/// the global offset table (`auipc` of `%tls_ie_pcrel_hi`, `ld`); the
/// dynamic models, the descriptor of the variable (TLSDESC: `auipc`, `ld`,
/// `addi` and `jalr t0`, whose function gives the offset in a0 and keeps
/// every other register). The linker relaxes the last two, as those of
/// clang, when it links an executable.
pub fn tls_access(name: &str, symbol: &str, model: tls::Model) -> CompiledFunction {
    tls_access_of(name, symbol, model, 8)
}

/// [`tls_access`] with pointers of `ptr` bytes: those of RISC-V 32 (4) are
/// loaded by `lw`, and nothing else differs.
fn tls_access_of(name: &str, symbol: &str, model: tls::Model, ptr: u32) -> CompiledFunction {
    let reloc = |offset, kind, addend| CodeReloc { offset, kind, symbol: symbol.into(), addend };
    match model {
        tls::Model::LocalExec => tls_address(name, symbol),
        tls::Model::InitialExec => {
            let words = [
                enc_u(0x17, A0, 0),                 // auipc a0, %tls_ie_pcrel_hi(symbol)
                enc_i(0x03, A0, width(ptr), A0, 0), // ld a0, %pcrel_lo(the auipc)(a0)
                add(A0, A0, TP),
                RET,
            ];
            function(
                name.into(),
                &words,
                vec![reloc(0, RelocKind::RvTlsGotHi20, 0), reloc(4, RelocKind::RvPcrelLo12I, 0)],
            )
        }
        tls::Model::GeneralDynamic | tls::Model::LocalDynamic => {
            let words = [
                enc_u(0x17, A0, 0),                 // auipc a0, %tlsdesc_hi(symbol)
                enc_i(0x03, A1, width(ptr), A0, 0), // ld a1, %tlsdesc_load_lo(the auipc)(a0)
                addi(A0, A0, 0),                    // addi a0, a0, %tlsdesc_add_lo(the auipc)
                enc_i(0x67, T0, 0, A1, 0),          // jalr t0, 0(a1), %tlsdesc_call(the auipc)
                add(A0, A0, TP),
                RET,
            ];
            let relocs = vec![
                reloc(0, RelocKind::RvTlsDescHi20, 0),
                reloc(4, RelocKind::RvTlsDescLoadLo12, 0),
                reloc(8, RelocKind::RvTlsDescAddLo12, 0),
                reloc(12, RelocKind::RvTlsDescCall, 0),
            ];
            function(name.into(), &words, relocs)
        }
    }
}

/// The function of [`tls_access`] for the dynamic models without
/// descriptors ([`ryvex_codegen::pic::Position::tls_get_addr`]): the entry
/// of the global offset table that describes the variable (`auipc` of
/// `%tls_gd_pcrel_hi`, `addi`) given to `__tls_get_addr`, as clang writes
/// it for Linux.
pub fn tls_access_by_call(name: &str, symbol: &str) -> CompiledFunction {
    tls_access_by_call_of(name, symbol, 8)
}

/// [`tls_access_by_call`] with pointers of `ptr` bytes: `sw` and `lw` keep
/// the return address on RISC-V 32.
fn tls_access_by_call_of(name: &str, symbol: &str, ptr: u32) -> CompiledFunction {
    let reloc = |offset, kind, symbol: &str| CodeReloc { offset, kind, symbol: symbol.into(), addend: 8 };
    let words = [
        addi(SP, SP, -16),
        enc_s(0x23, width(ptr), SP, RA, 8), // sd ra, 8(sp)
        enc_u(0x17, A0, 0),                 // auipc a0, %tls_gd_pcrel_hi(symbol)
        addi(A0, A0, 0),                    // addi a0, a0, %pcrel_lo(the auipc)
        enc_u(0x17, RA, 0),                 // auipc ra, %hi(__tls_get_addr@plt)
        enc_i(0x67, RA, 0, RA, 0),          // jalr ra, %lo(__tls_get_addr@plt)(ra)
        enc_i(0x03, RA, width(ptr), SP, 8), // ld ra, 8(sp)
        addi(SP, SP, 16),
        RET,
    ];
    let relocs = vec![
        CodeReloc { addend: 0, ..reloc(8, RelocKind::RvTlsGdHi20, symbol) },
        reloc(12, RelocKind::RvPcrelLo12I, symbol),
        CodeReloc { addend: 0, ..reloc(16, RelocKind::RvCall, "__tls_get_addr") },
    ];
    function(name.into(), &words, relocs)
}

/// The canary of the stack protector in the block of the thread, where
/// bionic keeps it (its slot `TLS_SLOT_STACK_GUARD`, 0x18 bytes below
/// `tp`), as clang reads it on Android:
/// [`ryvex_codegen::stack_protector::GUARD_FUNCTION`].
pub fn stack_guard() -> CompiledFunction {
    let words = [ld(A0, TP, -24), RET];
    function(ryvex_codegen::stack_protector::GUARD_FUNCTION.into(), &words, vec![])
}

/// The functions of [`ryvex_codegen::tls`] that `module` calls, for the
/// code compiled on this thread ([`ryvex_codegen::pic`]).
pub fn tls_functions(module: &ryvex_ir::Module) -> Vec<CompiledFunction> {
    tls_functions_of(module, 8)
}

/// [`tls_functions`] with pointers of `ptr` bytes: 8, or 4 for the backend
/// of RISC-V 32.
pub fn tls_functions_of(module: &ryvex_ir::Module, ptr: u32) -> Vec<CompiledFunction> {
    let by_call = ryvex_codegen::pic::current().tls_get_addr;
    tls::needed(module)
        .into_iter()
        .map(|(name, symbol, model)| match model {
            tls::Model::GeneralDynamic | tls::Model::LocalDynamic if by_call => {
                tls_access_by_call_of(&name, &symbol, ptr)
            }
            _ => tls_access_of(&name, &symbol, model, ptr),
        })
        .collect()
}

const A3: u8 = A0 + 3;
const A4: u8 = A0 + 4;
const A5: u8 = A0 + 5;
/// `fence w, w`: the stores before it are seen before those after it.
const FENCE_W_W: u32 = 0x0110_000f;

/// `sd rs2, imm(rs1)`.
fn sd(rs2: u8, rs1: u8, imm: i32) -> u32 {
    enc_s(0x23, 3, rs1, rs2, imm)
}

/// `ld rd, imm(rs1)`.
fn ld(rd: u8, rs1: u8, imm: i32) -> u32 {
    enc_i(0x03, rd, 3, rs1, imm)
}

/// A function that makes the system call `nr` with its arguments, which
/// are where the system takes them.
fn syscall(name: &str, nr: i32) -> CompiledFunction {
    function(name.into(), &[addi(A7, ZERO, nr), ECALL, RET], vec![])
}

/// `__ryvex_thread_spawn(stack_top, entry, arg, tls, ctid)`: `clone`
/// (flags, stack, parent's tid, tls, ctid). The entry and its argument
/// are written at the top of the new stack, from which the new thread
/// takes them: the system call keeps no register for it but `sp`.
fn spawn(name: &str) -> CompiledFunction {
    let flags = ryvex_codegen::threads::CLONE_FLAGS as i64;
    let (hi, lo) = hi_lo(flags);
    let words = [
        addi(T0, A0, -16),
        sd(A1, T0, 0), // the entry
        sd(A2, T0, 8), // its argument
        addi(A1, T0, 0),
        enc_u(0x37, A0, hi),        // lui a0, %hi(flags)
        enc_i(0x1b, A0, 0, A0, lo), // addiw a0, a0, %lo(flags)
        addi(A2, ZERO, 0),          // no parent's tid
        addi(A7, ZERO, 220),        // clone
        ECALL,
        enc_b(0, A0, ZERO, 8), // beqz a0, the new thread
        RET,
        // The new thread, on its stack.
        ld(T0, SP, 0),
        ld(A0, SP, 8),
        addi(S0, ZERO, 0),
        enc_i(0x67, RA, 0, T0, 0), // jalr ra, 0(t0)
        addi(A0, ZERO, 0),
        addi(A7, ZERO, 93), // exit, of this thread
        ECALL,
        UNIMP,
    ];
    function(name.into(), &words, vec![])
}

/// The functions of [`ryvex_codegen::threads`] in the machine code of
/// RISC-V 64 Linux, if `name` is one: the atomic operations are those of
/// [`atomic`], the thread pointer is `tp`.
pub fn helper(name: &str) -> Option<CompiledFunction> {
    if let Some((op, size)) = ryvex_codegen::threads::atomic_of_name(name) {
        let op = *Atomic::ALL.iter().find(|a| a.name() == op)?;
        return Some(atomic(op, size));
    }
    Some(match name.strip_prefix("__ryvex_thread_")? {
        "self" => function(name.into(), &[addi(A0, TP, 0), RET], vec![]),
        "set_self" => function(name.into(), &[addi(TP, A0, 0), addi(A0, ZERO, 0), RET], vec![]),
        "spawn" => spawn(name),
        "futex" => syscall(name, 98),
        "map" => {
            // mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0)
            let words = [
                addi(A1, A0, 0),
                addi(A0, ZERO, 0),
                addi(A2, ZERO, 3),
                enc_u(0x37, A3, 4), // lui a3, 4
                addi(A3, A3, 0x22),
                addi(A4, ZERO, -1),
                addi(A5, ZERO, 0),
                addi(A7, ZERO, 222),
                ECALL,
                RET,
            ];
            function(name.into(), &words, vec![])
        }
        "protect" => syscall(name, 226),
        "yield" => syscall(name, 124),
        "affinity" => syscall(name, 123),
        "publish" => function(name.into(), &[FENCE_W_W, RET], vec![]),
        _ => return None,
    })
}

/// The atomic operations `module` calls ([`ryvex_codegen::threads::atomics`]),
/// which its object gets.
pub fn atomics(module: &ryvex_ir::Module) -> Vec<CompiledFunction> {
    ryvex_codegen::threads::atomics(module).iter().filter_map(|name| helper(name)).collect()
}

/// Adds to `obj` the functions of [`ryvex_codegen::threads`] that
/// `module` calls and that it does not hold yet.
pub fn add_needed(module: &ryvex_ir::Module, obj: &mut ryvex_codegen::Object) -> ryvex_codegen::Result<()> {
    for name in ryvex_codegen::threads::needed(module) {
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

    /// The words an assembler gives for the functions of threads.
    #[test]
    fn threads() {
        let w = |name: &str| words(&helper(name).unwrap());
        // mv a0, tp; mv tp, a0; li a0, 0
        assert_eq!(w("__ryvex_thread_self"), [0x00020513, RET]);
        assert_eq!(w("__ryvex_thread_set_self"), [0x00050213, 0x00000513, RET]);
        // li a7, 98; ecall
        assert_eq!(w("__ryvex_thread_futex"), [0x06200893, ECALL, RET]);
        // lui a3, 4; addi a3, a3, 0x22; li a4, -1
        assert_eq!(w("__ryvex_thread_map")[3..6], [0x000046b7, 0x02268693, 0xfff00713]);
        // fence w, w
        assert_eq!(w("__ryvex_thread_publish"), [0x0110000f, RET]);
        assert_eq!(
            w("__ryvex_thread_spawn"),
            [
                0xff050293, // addi t0, a0, -16
                0x00b2b023, // sd a1, 0(t0)
                0x00c2b423, // sd a2, 8(t0)
                0x00028593, // mv a1, t0
                0x002d1537, // lui a0, 0x2d1
                0xf005051b, // addiw a0, a0, -256: 0x2d0f00
                0x00000613, // li a2, 0
                0x0dc00893, // li a7, 220
                ECALL, 0x00050463, // beqz a0, 8
                RET, 0x00013283, // ld t0, 0(sp)
                0x00813503, // ld a0, 8(sp)
                0x00000413, // li s0, 0
                0x000280e7, // jalr ra, 0(t0)
                0x00000513, // li a0, 0
                0x05d00893, // li a7, 93
                ECALL, UNIMP,
            ]
        );
        assert_eq!(w("__ryvex_atomic_cas_8"), words(&atomic(Atomic::CompareSwap, 8)));
        assert!(helper("__ryvex_thread_other").is_none());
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

    /// The instructions of clang for the other models; the relocations
    /// after the `auipc` name it by its offset, 0.
    #[test]
    fn thread_local_address_in_each_model() {
        use RelocKind::*;
        assert_eq!(tls_access("a", "x", tls::Model::LocalExec), tls_address("a", "x"));
        let f = tls_access("a", "x", tls::Model::InitialExec);
        // auipc a0, 0; ld a0, 0(a0); add a0, a0, tp; ret
        assert_eq!(words(&f), [0x00000517, 0x00053503, 0x00450533, 0x00008067]);
        let kinds: Vec<(u32, RelocKind, i64)> = f.relocs.iter().map(|r| (r.offset, r.kind, r.addend)).collect();
        assert_eq!(kinds, [(0, RvTlsGotHi20, 0), (4, RvPcrelLo12I, 0)]);
        for model in [tls::Model::GeneralDynamic, tls::Model::LocalDynamic] {
            let f = tls_access("a", "x", model);
            // auipc a0, 0; ld a1, 0(a0); addi a0, a0, 0; jalr t0, 0(a1); add a0, a0, tp; ret
            assert_eq!(words(&f), [0x00000517, 0x00053583, 0x00050513, 0x000582e7, 0x00450533, 0x00008067]);
            let kinds: Vec<(u32, RelocKind)> = f.relocs.iter().map(|r| (r.offset, r.kind)).collect();
            assert_eq!(kinds, [(0, RvTlsDescHi20), (4, RvTlsDescLoadLo12), (8, RvTlsDescAddLo12), (12, RvTlsDescCall)]);
            assert!(f.relocs.iter().all(|r| r.symbol == "x" && r.addend == 0));
        }
        let f = tls_access_by_call("a", "x");
        // addi sp, sp, -16; sd ra, 8(sp); auipc a0, 0; addi a0, a0, 0; auipc ra, 0; jalr ra, 0(ra);
        // ld ra, 8(sp); addi sp, sp, 16; ret
        assert_eq!(
            words(&f),
            [
                0xff010113, 0x00113423, 0x00000517, 0x00050513, 0x00000097, 0x000080e7, 0x00813083, 0x01010113,
                0x00008067
            ]
        );
        let relocs: Vec<(u32, RelocKind, &str, i64)> =
            f.relocs.iter().map(|r| (r.offset, r.kind, r.symbol.as_str(), r.addend)).collect();
        assert_eq!(relocs, [(8, RvTlsGdHi20, "x", 0), (12, RvPcrelLo12I, "x", 8), (16, RvCall, "__tls_get_addr", 0)]);
    }

    /// On RISC-V 32, `lw` and `sw` in the place of `ld` and `sd`, with the
    /// same relocations.
    #[test]
    fn thread_local_address_of_32_bits() {
        let of = |model| tls_access_of("a", "x", model, 4);
        assert_eq!(of(tls::Model::LocalExec), tls_address("a", "x"));
        let f = of(tls::Model::InitialExec);
        assert_eq!(words(&f), [0x00000517, 0x00052503, 0x00450533, 0x00008067]);
        assert_eq!(f.relocs, tls_access("a", "x", tls::Model::InitialExec).relocs);
        let f = of(tls::Model::GeneralDynamic);
        assert_eq!(words(&f), [0x00000517, 0x00052583, 0x00050513, 0x000582e7, 0x00450533, 0x00008067]);
        assert_eq!(f.relocs, tls_access("a", "x", tls::Model::GeneralDynamic).relocs);
        let (f, wide) = (tls_access_by_call_of("a", "x", 4), tls_access_by_call("a", "x"));
        assert_eq!((words(&f)[1], words(&f)[6]), (0x00112423, 0x00812083));
        assert_eq!((words(&f).len(), &f.relocs), (words(&wide).len(), &wide.relocs));
    }
}
