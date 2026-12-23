//! Small functions written directly in machine code, for what the IR has no
//! instruction for: atomic operations on memory, and the address of a
//! thread-local variable (in each model of ELF, [`tls_access`]). A frontend
//! adds the ones it calls to the object of its module; they follow LP64D and only write registers a call may
//! overwrite.
//!
//! The atomic operations are loops of `ll` / `sc` on 4 and 8 bytes; on 1 and
//! 2 bytes, which these instructions do not know, the loop works on the
//! aligned 4-byte word that holds them and leaves its other bytes as they
//! are. Loads and stores are plain ones between two barriers (`dbar 0`). All
//! have the ordering of sequential consistency, whatever ordering the
//! program asked for. Operands and results are 64-bit integers; an operation
//! on 1, 2 or 4 bytes reads the low bytes of its operands and clears the
//! bits above its result.
//!
//! [`helper`] gives these, and the other functions of
//! [`ryvex_codegen::threads`] a module that starts threads calls:
//! the thread pointer is `tp`, the system calls those of LoongArch64
//! Linux (`clone` takes `ctid` before `tls`, as the generic ones do);
//! [`crate::compile_executable`] adds those the module calls.

use crate::inst::{
    A0, A1, A2, A7, BREAK, FP, LoadOp, RA, SP, SYSCALL, StoreOp, T0, ZERO, enc_2r, enc_3r, enc_i12, enc_i20,
    with_offset,
};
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
pub const TP: u8 = 2;
const T1: u8 = T0 + 1;
const T2: u8 = T0 + 2;
const T3: u8 = T0 + 3;
const T4: u8 = T0 + 4;
const T5: u8 = T0 + 5;

const ADD_W: u32 = 0x0010_0000;
const ADD_D: u32 = 0x0010_8000;
const NOR: u32 = 0x0014_0000;
const AND: u32 = 0x0014_8000;
const OR: u32 = 0x0015_0000;
const SLL_W: u32 = 0x0017_0000;
const SRL_W: u32 = 0x0017_8000;
const SLLI_W: u32 = 0x0040_8000;
const SLLI_D: u32 = 0x0041_0000;
const BSTRINS_D: u32 = 0x0080_0000;
const BSTRPICK_D: u32 = 0x00c0_0000;
const ANDI: u32 = 0x0340_0000;
const ORI: u32 = 0x0380_0000;
const LU12I_W: u32 = 0x1400_0000;
const LL_W: u32 = 0x2000_0000;
const SC_W: u32 = 0x2100_0000;
/// `dbar 0`: a full barrier.
const DBAR: u32 = 0x3872_0000;
const BEQZ: u32 = 0x4000_0000;
const B: u32 = 0x5000_0000;
const BNE: u32 = 0x5c00_0000;
/// `jirl $zero, $ra, 0`.
const RET: u32 = 0x4c00_0000 | (RA as u32) << 5;

/// `ll.w` / `ll.d rd, rj, 0`: the load of an exclusive pair; `ll.w` extends
/// the sign of what it reads.
fn ll(size: u32, rd: u8, rj: u8) -> u32 {
    enc_2r(if size == 8 { LL_W | 0x0200_0000 } else { LL_W }, rd, rj)
}

/// `sc.w` / `sc.d rd, rj, 0`: stores `rd`, which is then 1 if the store was
/// done and 0 if not.
fn sc(size: u32, rd: u8, rj: u8) -> u32 {
    enc_2r(if size == 8 { SC_W | 0x0200_0000 } else { SC_W }, rd, rj)
}

/// `move rd, rj`.
fn mv(rd: u8, rj: u8) -> u32 {
    enc_3r(OR, rd, rj, ZERO)
}

/// `beqz rj`, to `words` instructions from here.
fn beqz(rj: u8, words: i32) -> u32 {
    with_offset(BEQZ | (rj as u32) << 5, 4 * words)
}

/// `bne rj, rd`, to `words` instructions from here.
fn bne(rj: u8, rd: u8, words: i32) -> u32 {
    with_offset(enc_2r(BNE, rd, rj), 4 * words)
}

/// `b`, to `words` instructions from here.
fn b(words: i32) -> u32 {
    with_offset(B, 4 * words)
}

/// `rd` = the low `size` bytes of `rj`, the bits above them cleared; a move
/// for 8 bytes.
fn low_bytes(size: u32, rd: u8, rj: u8) -> u32 {
    if size == 8 { mv(rd, rj) } else { enc_2r(BSTRPICK_D | (8 * size - 1) << 16, rd, rj) }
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
        enc_i12(ANDI, T0, A0, 3),
        enc_2r(BSTRINS_D | 1 << 16, A0, ZERO), // bstrins.d a0, zero, 1, 0
        enc_i12(SLLI_D, T0, T0, 3),
    ];
    if size == 1 {
        w.push(enc_i12(ORI, T1, ZERO, 255));
    } else {
        w.push(enc_i20(LU12I_W, T1, 15));
        w.push(enc_i12(ORI, T1, T1, 4095));
    }
    w.extend([
        enc_3r(SLL_W, T1, T1, T0),
        enc_3r(NOR, T4, T1, ZERO),
        enc_3r(SLL_W, A1, A1, T0),
        enc_3r(AND, A1, A1, T1),
    ]);
    match op {
        Atomic::Swap => w.extend([
            ll(4, T2, A0),
            enc_3r(AND, T3, T2, T4),
            enc_3r(OR, T3, T3, A1),
            sc(4, T3, A0),
            beqz(T3, -4),
            enc_3r(AND, T2, T2, T1),
            enc_3r(SRL_W, A0, T2, T0),
            RET,
        ]),
        Atomic::Add => w.extend([
            ll(4, T2, A0),
            enc_3r(ADD_W, T3, T2, A1),
            enc_3r(AND, T3, T3, T1),
            enc_3r(AND, T5, T2, T4),
            enc_3r(OR, T3, T3, T5),
            sc(4, T3, A0),
            beqz(T3, -6),
            enc_3r(AND, T2, T2, T1),
            enc_3r(SRL_W, A0, T2, T0),
            RET,
        ]),
        _ => w.extend([
            enc_3r(SLL_W, A2, A2, T0),
            enc_3r(AND, A2, A2, T1),
            ll(4, T2, A0),
            enc_3r(AND, T3, T2, T1),
            bne(T3, A1, 7), // to the failure
            enc_3r(AND, T5, T2, T4),
            enc_3r(OR, T5, T5, A2),
            sc(4, T5, A0),
            beqz(T5, -6),
            enc_i12(ORI, A1, ZERO, 1),
            b(3),
            DBAR,
            enc_i12(ORI, A1, ZERO, 0),
            enc_3r(SRL_W, A0, T3, T0),
            RET,
        ]),
    }
    w
}

/// The helper of an atomic operation on `size` bytes (1, 2, 4 or 8), named
/// by [`atomic_name`].
pub fn atomic(op: Atomic, size: u32) -> CompiledFunction {
    assert!(matches!(size, 1 | 2 | 4 | 8) || op == Atomic::Fence, "an atomic operation on {size} bytes");
    let words = match op {
        // ld.bu, ld.hu, ld.wu, ld.d between two barriers.
        Atomic::Load => {
            let load = match size {
                1 => LoadOp::Bu,
                2 => LoadOp::Hu,
                4 => LoadOp::Wu,
                _ => LoadOp::D,
            };
            vec![DBAR, enc_i12(load as u32, A0, A0, 0), DBAR, RET]
        }
        // st.b, st.h, st.w, st.d between two barriers.
        Atomic::Store => {
            let store = match size {
                1 => StoreOp::B,
                2 => StoreOp::H,
                4 => StoreOp::W,
                _ => StoreOp::D,
            };
            vec![DBAR, enc_i12(store as u32, A1, A0, 0), DBAR, RET]
        }
        Atomic::Fence => vec![DBAR, RET],
        Atomic::Swap | Atomic::Add | Atomic::CompareSwap if size < 4 => narrow(op, size),
        Atomic::Swap => {
            vec![ll(size, T0, A0), mv(T1, A1), sc(size, T1, A0), beqz(T1, -3), low_bytes(size, A0, T0), RET]
        }
        Atomic::Add => vec![
            ll(size, T0, A0),
            enc_3r(ADD_D, T1, T0, A1),
            sc(size, T1, A0),
            beqz(T1, -3),
            low_bytes(size, A0, T0),
            RET,
        ],
        Atomic::CompareSwap => {
            let mut w = vec![];
            if size == 4 {
                // `ll.w` extends the sign of what it reads.
                w.push(enc_i12(SLLI_W, A1, A1, 0));
            }
            w.extend([
                ll(size, T0, A0),
                bne(T0, A1, 6), // to the failure
                mv(T1, A2),
                sc(size, T1, A0),
                beqz(T1, -4),
                enc_i12(ORI, A1, ZERO, 1),
                b(3),
                DBAR,
                enc_i12(ORI, A1, ZERO, 0),
                low_bytes(size, A0, T0),
                RET,
            ]);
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
        enc_i20(LU12I_W, A0, 0), // lu12i.w a0, %le_hi20(symbol)
        enc_i12(ORI, A0, A0, 0), // ori a0, a0, %le_lo12(symbol)
        enc_3r(ADD_D, A0, A0, TP),
        RET,
    ];
    function(name.into(), &words, vec![reloc(0, RelocKind::LaTlsLeHi20), reloc(4, RelocKind::LaTlsLeLo12)])
}

/// `ld.d`, `st.d`, `pcalau12i` and `bl`.
const LD_D: u32 = 0x28c0_0000;
const ST_D: u32 = 0x29c0_0000;
const PCALAU12I: u32 = 0x1a00_0000;
const BL: u32 = 0x5400_0000;

/// A function `name() -> ptr` that gives the address, in the running thread,
/// of the thread-local variable `symbol`, in a model of
/// [`ryvex_codegen::tls`], with the instructions and the relocations of
/// clang: local-exec as [`tls_address`]; initial-exec, the offset read from
/// the global offset table (`pcalau12i` and `ld.d`); the dynamic models, the
/// entries of the table that describe the variable given to
/// `__tls_get_addr`. The psABI reads those of local-dynamic as those of
/// general-dynamic, with a relocation of its own.
pub fn tls_access(name: &str, symbol: &str, model: tls::Model) -> CompiledFunction {
    let reloc = |offset, kind, symbol: &str| CodeReloc { offset, kind, symbol: symbol.into(), addend: 0 };
    let entries = match model {
        tls::Model::LocalExec => return tls_address(name, symbol),
        tls::Model::InitialExec => {
            let words = [
                enc_i20(PCALAU12I, A0, 0), // pcalau12i a0, %ie_pc_hi20(symbol)
                enc_i12(LD_D, A0, A0, 0),  // ld.d a0, a0, %ie_pc_lo12(symbol)
                enc_3r(ADD_D, A0, A0, TP),
                RET,
            ];
            let relocs = vec![
                reloc(0, RelocKind::Tls(tls::Reloc::LaIeHi20), symbol),
                reloc(4, RelocKind::Tls(tls::Reloc::LaIeLo12), symbol),
            ];
            return function(name.into(), &words, relocs);
        }
        tls::Model::GeneralDynamic => tls::Reloc::LaGdHi20,
        tls::Model::LocalDynamic => tls::Reloc::LaLdHi20,
    };
    let words = [
        enc_i12(ADDI_D, SP, SP, -16),
        enc_i12(ST_D, RA, SP, 8),
        enc_i20(PCALAU12I, A0, 0),  // pcalau12i a0, %gd_pc_hi20(symbol)
        enc_i12(ADDI_D, A0, A0, 0), // addi.d a0, a0, %got_pc_lo12(symbol)
        BL,                         // bl __tls_get_addr
        enc_i12(LD_D, RA, SP, 8),
        enc_i12(ADDI_D, SP, SP, 16),
        RET,
    ];
    let relocs = vec![
        reloc(8, RelocKind::Tls(entries), symbol),
        reloc(12, RelocKind::LaGotLo12, symbol),
        reloc(16, RelocKind::LaB26, "__tls_get_addr"),
    ];
    function(name.into(), &words, relocs)
}

/// The functions of [`ryvex_codegen::tls`] that `module` calls, for the
/// code compiled on this thread ([`ryvex_codegen::pic`]).
pub fn tls_functions(module: &ryvex_ir::Module) -> Vec<CompiledFunction> {
    tls::needed(module).into_iter().map(|(name, symbol, model)| tls_access(&name, &symbol, model)).collect()
}

const A3: u8 = A0 + 3;
const A4: u8 = A0 + 4;
const A5: u8 = A0 + 5;
const ADDI_D: u32 = 0x02c0_0000;
const JIRL: u32 = 0x4c00_0000;

/// A function that makes the system call `nr` with its arguments, which
/// are where the system takes them.
fn syscall(name: &str, nr: i32) -> CompiledFunction {
    function(name.into(), &[enc_i12(ORI, A7, ZERO, nr), SYSCALL, RET], vec![])
}

/// `__ryvex_thread_spawn(stack_top, entry, arg, tls, ctid)`: `clone`
/// (flags, stack, parent's tid, ctid, tls: LoongArch keeps the order of
/// the generic system calls, where RISC-V and AArch64 put `tls` before
/// `ctid`). The entry and its argument
/// are written at the top of the new stack, from which the new thread
/// takes them: a system call keeps neither `t0` to `t8` nor, in the new
/// thread, any register but `sp` and `tp` that the code could count on.
fn spawn(name: &str) -> CompiledFunction {
    let flags = ryvex_codegen::threads::CLONE_FLAGS;
    let words = [
        enc_i12(ADDI_D, T0, A0, -16),
        enc_i12(StoreOp::D as u32, A1, T0, 0), // the entry
        enc_i12(StoreOp::D as u32, A2, T0, 8), // its argument
        mv(A1, T0),
        enc_i20(LU12I_W, A0, (flags >> 12) as i32),
        enc_i12(ORI, A0, A0, (flags & 0xfff) as i32),
        mv(A2, ZERO), // no parent's tid
        mv(T1, A3),
        mv(A3, A4),                  // ctid
        mv(A4, T1),                  // tls
        enc_i12(ORI, A7, ZERO, 220), // clone
        SYSCALL,
        beqz(A0, 2), // the new thread
        RET,
        // The new thread, on its stack.
        enc_i12(LoadOp::D as u32, T0, SP, 0),
        enc_i12(LoadOp::D as u32, A0, SP, 8),
        mv(FP, ZERO),
        enc_2r(JIRL, RA, T0), // jirl ra, t0, 0
        mv(A0, ZERO),
        enc_i12(ORI, A7, ZERO, 93), // exit, of this thread
        SYSCALL,
        BREAK,
    ];
    function(name.into(), &words, vec![])
}

/// The functions of [`ryvex_codegen::threads`] in the machine code of
/// LoongArch64 Linux, if `name` is one: the atomic operations are those
/// of [`atomic`], the thread pointer is `tp`.
pub fn helper(name: &str) -> Option<CompiledFunction> {
    if let Some((op, size)) = ryvex_codegen::threads::atomic_of_name(name) {
        let op = *Atomic::ALL.iter().find(|a| a.name() == op)?;
        return Some(atomic(op, size));
    }
    if let Some((op, hint)) = ryvex_codegen::threads::barrier_of_name(name) {
        let word = match op {
            "dbar" => DBAR | hint,
            "ibar" => DBAR | 1 << 15 | hint,
            _ => return None,
        };
        return Some(function(name.into(), &[word, RET], vec![]));
    }
    Some(match name.strip_prefix("__ryvex_thread_")? {
        "self" => function(name.into(), &[mv(A0, TP), RET], vec![]),
        "set_self" => function(name.into(), &[mv(TP, A0), mv(A0, ZERO), RET], vec![]),
        "spawn" => spawn(name),
        "futex" => syscall(name, 98),
        "map" => {
            // mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0)
            let words = [
                mv(A1, A0),
                mv(A0, ZERO),
                enc_i12(ORI, A2, ZERO, 3),
                enc_i20(LU12I_W, A3, 4),
                enc_i12(ORI, A3, A3, 0x22),
                enc_i12(ADDI_D, A4, ZERO, -1),
                mv(A5, ZERO),
                enc_i12(ORI, A7, ZERO, 222),
                SYSCALL,
                RET,
            ];
            function(name.into(), &words, vec![])
        }
        "protect" => syscall(name, 226),
        "yield" => syscall(name, 124),
        "affinity" => syscall(name, 123),
        // A full barrier: the stores before it are seen before those after.
        "publish" => function(name.into(), &[DBAR, RET], vec![]),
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
        // ll.w t0, a0, 0; sc.w t1, a0, 0; the same on doublewords
        assert_eq!([ll(4, T0, A0), sc(4, T1, A0)], [0x2000008c, 0x2100008d]);
        assert_eq!([ll(8, T0, A0), sc(8, T1, A0)], [0x2200008c, 0x2300008d]);
        // dbar 0; ret
        assert_eq!([DBAR, RET], [0x38720000, 0x4c000020]);
        // move t1, a1; beqz t1, -12; bne t0, a1, 24; b 12
        assert_eq!([mv(T1, A1), beqz(T1, -3), bne(T0, A1, 6), b(3)], [0x001500ad, 0x43fff5bf, 0x5c001985, 0x50000c00]);
        // bstrpick.d a0, t0, 31, 0; bstrins.d a0, zero, 1, 0; slli.w a1, a1, 0
        assert_eq!(low_bytes(4, A0, T0), 0x00df0184);
        assert_eq!(enc_2r(BSTRINS_D | 1 << 16, A0, ZERO), 0x00810004);
        assert_eq!(enc_i12(SLLI_W, A1, A1, 0), 0x004080a5);
        // dbar 0; ld.bu a0, a0, 0; dbar 0; ret
        assert_eq!(words(&atomic(Atomic::Load, 1)), [0x38720000, 0x2a000084, 0x38720000, 0x4c000020]);
        // dbar 0; st.d a1, a0, 0; dbar 0; ret
        assert_eq!(words(&atomic(Atomic::Store, 8)), [0x38720000, 0x29c00085, 0x38720000, 0x4c000020]);
        // ll.d t0, a0, 0; add.d t1, t0, a1; sc.d t1, a0, 0; beqz t1, -12; move a0, t0; ret
        assert_eq!(
            words(&atomic(Atomic::Add, 8)),
            [0x2200008c, 0x0010958d, 0x2300008d, 0x43fff5bf, 0x00150184, 0x4c000020]
        );
        // andi t0, a0, 3; bstrins.d a0, zero, 1, 0; slli.d t0, t0, 3; lu12i.w t1, 15; ori t1, t1, 4095
        assert_eq!(words(&atomic(Atomic::Swap, 2))[..5], [0x03400c8c, 0x00810004, 0x00410d8c, 0x140001ed, 0x03bffdad]);
        // sll.w t1, t1, t0; nor t4, t1, zero
        assert_eq!(words(&atomic(Atomic::Swap, 1))[4..6], [0x001731ad, 0x001401b0]);
    }

    #[test]
    fn barriers() {
        let w = |name: &str| words(&helper(name).unwrap());
        // ibar 0; ret; dbar 0x700; ret
        assert_eq!(w("__ryvex_barrier_ibar_0"), [0x38728000, 0x4c000020]);
        assert_eq!(w("__ryvex_barrier_dbar_1792"), [0x38720700, 0x4c000020]);
        assert!(helper("__ryvex_barrier_isb_15").is_none());
    }

    /// The words an assembler gives for the functions of threads.
    #[test]
    fn threads() {
        let w = |name: &str| words(&helper(name).unwrap());
        // move a0, tp; move tp, a0; move a0, zero
        assert_eq!(w("__ryvex_thread_self"), [0x00150044, RET]);
        assert_eq!(w("__ryvex_thread_set_self"), [0x00150082, 0x00150004, RET]);
        // ori a7, zero, 98; syscall 0
        assert_eq!(w("__ryvex_thread_futex"), [0x0381880b, 0x002b0000, RET]);
        // lu12i.w a3, 4; ori a3, a3, 0x22; addi.d a4, zero, -1
        assert_eq!(w("__ryvex_thread_map")[3..6], [0x14000087, 0x038088e7, 0x02fffc08]);
        assert_eq!(w("__ryvex_thread_publish"), [DBAR, RET]);
        assert_eq!(
            w("__ryvex_thread_spawn"),
            [
                0x02ffc08c, // addi.d t0, a0, -16
                0x29c00185, // st.d a1, t0, 0
                0x29c02186, // st.d a2, t0, 8
                0x00150185, // move a1, t0
                0x14005a04, // lu12i.w a0, 0x2d0
                0x03bc0084, // ori a0, a0, 0xf00
                0x00150006, // move a2, zero
                0x001500ed, // move t1, a3
                0x00150107, // move a3, a4
                0x001501a8, // move a4, t1
                0x0383700b, // ori a7, zero, 220
                0x002b0000, // syscall 0
                0x40000880, // beqz a0, 8
                RET, 0x28c0006c, // ld.d t0, sp, 0
                0x28c02064, // ld.d a0, sp, 8
                0x00150016, // move fp, zero
                0x4c000181, // jirl ra, t0, 0
                0x00150004, // move a0, zero
                0x0381740b, // ori a7, zero, 93
                0x002b0000, // syscall 0
                0x002a0000, // break 0
            ]
        );
        assert_eq!(w("__ryvex_atomic_cas_8"), words(&atomic(Atomic::CompareSwap, 8)));
        assert!(helper("__ryvex_thread_other").is_none());
    }

    #[test]
    fn thread_local_address() {
        let f = tls_address("__ryvex_tls_addr.x", "x");
        // lu12i.w a0, 0; ori a0, a0, 0; add.d a0, a0, tp; ret
        assert_eq!(words(&f), [0x14000004, 0x03800084, 0x00108884, 0x4c000020]);
        let kinds: Vec<(u32, RelocKind)> = f.relocs.iter().map(|r| (r.offset, r.kind)).collect();
        assert_eq!(kinds, [(0, RelocKind::LaTlsLeHi20), (4, RelocKind::LaTlsLeLo12)]);
        assert!(f.relocs.iter().all(|r| r.symbol == "x"));
    }
}
