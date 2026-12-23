//! Small functions written directly in machine code, for what the IR has no
//! instruction for: the atomic operations on memory and the functions of
//! threads of [`ryvex_codegen::threads`]. [`crate::compile_executable`]
//! adds those a module calls to its executable; they follow n64, need
//! nothing in `$t9` or `$gp`, and only write registers a call may
//! overwrite. [`tls_access`] is the address of a thread-local variable, in
//! each model of ELF ([`ryvex_codegen::tls`]).
//!
//! The atomic operations are loops of a load that links and a conditional
//! store (`lld` / `scd` on 8 bytes, `ll` / `sc` on 4), between two `sync`;
//! on 1 and 2 bytes, which MIPS cannot link, the loop works on the aligned
//! word that holds them and leaves its other bytes as they are, which are
//! at the other end of the word in the big-endian order. Loads and stores
//! are plain ones between two `sync`. All have the ordering of sequential
//! consistency, whatever ordering the program asked for. Operands and
//! results are 64-bit integers; an operation on 1, 2 or 4 bytes reads the
//! low bytes of its operands and clears the bits above its result.
//!
//! The thread pointer is the `UserLocal` register, which `rdhwr $3, $29`
//! reads (the system gives it, or emulates the instruction) and the system
//! call `set_thread_area` writes. The system calls are those of n64
//! (numbers from 5000): an error comes back as its positive number with
//! `$a3` not zero, and is made negative here. `clone` takes `tls` before
//! `ctid`.
//!
//! Each function exists for both byte orders: the one without a parameter
//! is for `mips64el`.

use crate::inst::{
    A0, A1, A2, A3, AT, FP, GP, RA, SP, SYSCALL, T0, T1, T2, T3, T9, V0, V1, ZERO, enc_i, enc_r, with_offset,
};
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

const A4: u8 = A0 + 4;
const A5: u8 = A0 + 5;

const SYNC: u32 = 0x0000_000f;
const NOP: u32 = 0;
const BREAK: u32 = 0x0000_000d;
/// `jr $ra`.
const JR_RA: u32 = 0x03e0_0008;
/// `jalr $t9`: the callee finds its address in `$t9`, as n64 asks.
const JALR_T9: u32 = 0x0320_f809;
/// `rdhwr $3, $29`: the thread pointer into `$v1`, the form the system
/// emulates fastest where the processor lacks it.
const RDHWR_V1_ULR: u32 = 0x7c03_e83b;

/// `op rt, off(base)`: a load or a store.
fn mem(op: u32, rt: u8, base: u8, off: i32) -> u32 {
    enc_i(op, base, rt, off)
}

/// The load of `size` bytes that clears the bits above them: `lbu`,
/// `lhu`, `lwu`, `ld`.
fn load_op(size: u32) -> u32 {
    match size {
        1 => 0x24,
        2 => 0x25,
        4 => 0x27,
        _ => 0x37,
    }
}

/// `sb`, `sh`, `sw`, `sd`.
fn store_op(size: u32) -> u32 {
    match size {
        1 => 0x28,
        2 => 0x29,
        4 => 0x2b,
        _ => 0x3f,
    }
}

/// `ll` or `lld`: a load that links the address (`ll` extends the sign of
/// its word).
fn load_linked(size: u32) -> u32 {
    if size == 8 { 0x34 } else { 0x30 }
}

/// `sc` or `scd`: stores if the link holds, and leaves 1 in its register
/// if it stored, else 0.
fn store_conditional(size: u32) -> u32 {
    if size == 8 { 0x3c } else { 0x38 }
}

fn or(rd: u8, rs: u8, rt: u8) -> u32 {
    enc_r(0x25, rs, rt, rd, 0)
}

fn and(rd: u8, rs: u8, rt: u8) -> u32 {
    enc_r(0x24, rs, rt, rd, 0)
}

fn nor(rd: u8, rs: u8, rt: u8) -> u32 {
    enc_r(0x27, rs, rt, rd, 0)
}

/// `addu` (32 bits, the result with its sign extended) or `daddu`.
fn add(size: u32, rd: u8, rs: u8, rt: u8) -> u32 {
    enc_r(if size == 8 { 0x2d } else { 0x21 }, rs, rt, rd, 0)
}

fn dsubu(rd: u8, rs: u8, rt: u8) -> u32 {
    enc_r(0x2f, rs, rt, rd, 0)
}

/// `sllv rd, rt, rs`: on 32 bits, the result with its sign extended.
fn sllv(rd: u8, rt: u8, rs: u8) -> u32 {
    enc_r(0x04, rs, rt, rd, 0)
}

/// `srlv rd, rt, rs`: on 32 bits.
fn srlv(rd: u8, rt: u8, rs: u8) -> u32 {
    enc_r(0x06, rs, rt, rd, 0)
}

/// `sll rd, rt, sa`: `sll rd, rt, 0` extends the sign of the low word.
fn sll(rd: u8, rt: u8, sa: u32) -> u32 {
    enc_r(0x00, 0, rt, rd, sa)
}

/// `movn rd, rs, rt`: `rd = rs` if `rt` is not zero.
fn movn(rd: u8, rs: u8, rt: u8) -> u32 {
    enc_r(0x0b, rs, rt, rd, 0)
}

/// `dext rt, rs, 0, 32`: the low word, the bits above it cleared.
fn dext32(rt: u8, rs: u8) -> u32 {
    0x7c00_f803 | ((rs as u32) << 21) | ((rt as u32) << 16)
}

fn daddiu(rt: u8, rs: u8, imm: i32) -> u32 {
    enc_i(0x19, rs, rt, imm)
}

fn andi(rt: u8, rs: u8, imm: i32) -> u32 {
    enc_i(0x0c, rs, rt, imm)
}

fn ori(rt: u8, rs: u8, imm: i32) -> u32 {
    enc_i(0x0d, rs, rt, imm)
}

fn xori(rt: u8, rs: u8, imm: i32) -> u32 {
    enc_i(0x0e, rs, rt, imm)
}

fn lui(rt: u8, imm: i32) -> u32 {
    enc_i(0x0f, 0, rt, imm)
}

/// `beq a, b`, to `words` instructions from the branch.
fn beq(a: u8, b: u8, words: i32) -> u32 {
    with_offset(enc_i(0x04, a, b, 0), 4 * words)
}

/// `bne a, b`, to `words` instructions from the branch.
fn bne(a: u8, b: u8, words: i32) -> u32 {
    with_offset(enc_i(0x05, a, b, 0), 4 * words)
}

fn function(order: ByteOrder, name: String, words: &[u32]) -> CompiledFunction {
    let mut code = vec![0; 4 * words.len()];
    for (w, bytes) in words.iter().zip(code.chunks_mut(4)) {
        order.write(*w as u64, bytes);
    }
    CompiledFunction { name, linkage: Linkage::Local, code, relocs: vec![], align: 4, thumb: false }
}

/// The helper of an atomic operation on `size` bytes (1, 2, 4 or 8), named
/// by [`atomic_name`], for `mips64el`.
pub fn atomic(op: Atomic, size: u32) -> CompiledFunction {
    atomic_in(ByteOrder::Little, op, size)
}

/// [`atomic`], for the target of the byte order given.
pub fn atomic_in(order: ByteOrder, op: Atomic, size: u32) -> CompiledFunction {
    assert!(matches!(size, 1 | 2 | 4 | 8) || op == Atomic::Fence, "an atomic operation on {size} bytes");
    let words = match op {
        Atomic::Load => vec![SYNC, mem(load_op(size), V0, A0, 0), SYNC, JR_RA, NOP],
        Atomic::Store => vec![SYNC, mem(store_op(size), A1, A0, 0), SYNC, JR_RA, NOP],
        Atomic::Fence => vec![SYNC, JR_RA, NOP],
        _ if size < 4 => narrow(order, op, size),
        _ => wide(op, size),
    };
    function(order, atomic_name(op, size), &words)
}

/// The loops on 4 and 8 bytes: a0 the address, a1 and a2 the operands, v0
/// the old value, `$at` what is stored.
fn wide(op: Atomic, size: u32) -> Vec<u32> {
    let (ll, sc) = (load_linked(size), store_conditional(size));
    let mut w = vec![];
    // `ll` extends the sign of its word: so here, for the comparison and
    // for `addu`, which wants operands of 32 bits so extended.
    if size == 4 && matches!(op, Atomic::Add | Atomic::CompareSwap) {
        w.push(sll(A1, A1, 0));
    }
    w.push(SYNC);
    match op {
        Atomic::Swap => w.extend([mem(ll, V0, A0, 0), or(AT, A1, ZERO), mem(sc, AT, A0, 0), beq(AT, ZERO, -3), NOP]),
        Atomic::Add => {
            w.extend([mem(ll, V0, A0, 0), add(size, AT, V0, A1), mem(sc, AT, A0, 0), beq(AT, ZERO, -3), NOP])
        }
        _ => w.extend([
            mem(ll, V0, A0, 0),
            bne(V0, A1, 9), // to the failure
            NOP,
            or(AT, A2, ZERO),
            mem(sc, AT, A0, 0),
            beq(AT, ZERO, -5),
            NOP,
            daddiu(V1, ZERO, 1),
            beq(ZERO, ZERO, 3),
            NOP,
            daddiu(V1, ZERO, 0),
        ]),
    }
    w.push(SYNC);
    if size == 4 {
        w.push(dext32(V0, V0));
    }
    w.extend([JR_RA, NOP]);
    w
}

/// The loops on 1 and 2 bytes, on the aligned word that holds them: t0 its
/// address, t1 the place of the value in it (in bits), t2 the mask of the
/// value, t3 that of the other bytes; a3 and a4 the operands in their
/// place.
fn narrow(order: ByteOrder, op: Atomic, size: u32) -> Vec<u32> {
    let mut w = vec![daddiu(T0, ZERO, -4), and(T0, A0, T0), andi(T1, A0, 3)];
    if order == ByteOrder::Big {
        w.push(xori(T1, T1, 4 - size as i32));
    }
    w.extend([
        sll(T1, T1, 3),
        ori(T2, ZERO, if size == 1 { 0xff } else { 0xffff }),
        sllv(T2, T2, T1),
        nor(T3, T2, ZERO),
        sllv(A3, A1, T1),
    ]);
    if op != Atomic::Add {
        w.push(and(A3, A3, T2));
    }
    if op == Atomic::CompareSwap {
        w.extend([sllv(A4, A2, T1), and(A4, A4, T2)]);
    }
    w.push(SYNC);
    match op {
        Atomic::Swap => w.extend([
            mem(0x30, V0, T0, 0),
            and(AT, V0, T3),
            or(AT, AT, A3),
            mem(0x38, AT, T0, 0),
            beq(AT, ZERO, -4),
            NOP,
        ]),
        Atomic::Add => w.extend([
            mem(0x30, V0, T0, 0),
            add(4, AT, V0, A3),
            and(AT, AT, T2),
            and(V1, V0, T3),
            or(AT, AT, V1),
            mem(0x38, AT, T0, 0),
            beq(AT, ZERO, -6),
            NOP,
        ]),
        _ => w.extend([
            mem(0x30, V0, T0, 0),
            and(AT, V0, T2),
            bne(AT, A3, 10), // to the failure
            NOP,
            and(AT, V0, T3),
            or(AT, AT, A4),
            mem(0x38, AT, T0, 0),
            beq(AT, ZERO, -7),
            NOP,
            daddiu(V1, ZERO, 1),
            beq(ZERO, ZERO, 3),
            NOP,
            daddiu(V1, ZERO, 0),
        ]),
    }
    w.extend([SYNC, and(V0, V0, T2), srlv(V0, V0, T1), JR_RA, NOP]);
    w
}

/// The number of a system call of n64.
const fn n64(nr: i32) -> i32 {
    5000 + nr
}

/// The system call `nr`, with its arguments where the system takes them:
/// an error, which comes with a3 not zero, is given back negative.
fn syscall_words(nr: i32) -> [u32; 6] {
    [daddiu(V0, ZERO, nr), SYSCALL, dsubu(AT, ZERO, V0), movn(V0, AT, A3), JR_RA, NOP]
}

/// `__ryvex_thread_spawn(stack_top, entry, arg, tls, ctid)`: `clone`
/// (flags, stack, parent's tid, tls, ctid). The entry and its argument
/// are written at the top of the new stack, from which the new thread
/// takes them: the system call keeps no register for it but `$sp`. The
/// entry is called with its address in `$t9`, and the thread ends with
/// `exit` when it returns.
fn spawn_words() -> Vec<u32> {
    let flags = ryvex_codegen::threads::CLONE_FLAGS as i32;
    vec![
        daddiu(T0, A0, -16),
        mem(0x3f, A1, T0, 0), // the entry
        mem(0x3f, A2, T0, 8), // its argument
        or(A1, T0, ZERO),
        lui(A0, flags >> 16),
        ori(A0, A0, flags & 0xffff),
        daddiu(A2, ZERO, 0), // no parent's tid
        daddiu(V0, ZERO, n64(55)),
        SYSCALL,
        bne(A3, ZERO, 6), // to the error
        NOP,
        beq(V0, ZERO, 7), // to the new thread
        NOP,
        JR_RA,
        NOP,
        dsubu(V0, ZERO, V0),
        JR_RA,
        NOP,
        // The new thread, on its stack.
        mem(0x37, T9, SP, 0),
        mem(0x37, A0, SP, 8),
        or(FP, ZERO, ZERO),
        JALR_T9,
        NOP,
        daddiu(A0, ZERO, 0),
        daddiu(V0, ZERO, n64(58)), // exit, of this thread
        SYSCALL,
        BREAK,
    ]
}

/// The functions of [`ryvex_codegen::threads`] in the machine code of
/// MIPS64 Linux (n64), if `name` is one, for `mips64el`.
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
        "self" => vec![RDHWR_V1_ULR, or(V0, V1, ZERO), JR_RA, NOP],
        "set_self" => syscall_words(n64(242)).to_vec(), // set_thread_area
        "spawn" => spawn_words(),
        "futex" => syscall_words(n64(194)).to_vec(),
        "map" => {
            // mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0),
            // MAP_ANONYMOUS being 0x800 and MAP_NORESERVE 0x400 on MIPS.
            let mut w = vec![
                or(A1, A0, ZERO),
                daddiu(A0, ZERO, 0),
                daddiu(A2, ZERO, 3),
                daddiu(A3, ZERO, 0xc02),
                daddiu(A4, ZERO, -1),
                daddiu(A5, ZERO, 0),
            ];
            w.extend(syscall_words(n64(9)));
            w
        }
        "protect" => syscall_words(n64(10)).to_vec(),
        "yield" => syscall_words(n64(23)).to_vec(),
        "affinity" => syscall_words(n64(196)).to_vec(),
        // The stores before it are seen before those after it.
        "publish" => vec![SYNC, JR_RA, NOP],
        _ => return None,
    };
    Some(function(order, name.into(), &words))
}

/// `ld`, `sd`, `jr $t9`.
const LD: u32 = 0x37;
const SD: u32 = 0x3f;
const JR_T9: u32 = 0x0320_0008;
/// `bal` to the instruction after its delay slot, whose address `$ra` then
/// holds.
const BAL_NEXT: u32 = 0x0411_0001;

/// A function `name() -> ptr` that gives the address, in the running thread,
/// of the thread-local variable `symbol`, in a model of
/// [`ryvex_codegen::tls`], with the relocations of clang: local-exec, an
/// offset added to the thread pointer; initial-exec, the same read from the
/// global offset table; the dynamic models, the entries of the table that
/// describe the variable, or the block of its module, given to
/// `__tls_get_addr`, and for local-dynamic the offset in the block added.
///
/// The value of `$gp` is computed from the address of an instruction that a
/// `bal` gives, not from `$t9`: the code of a fixed address calls with `jal`,
/// which leaves nothing there.
pub fn tls_access(order: ByteOrder, name: &str, symbol: &str, model: tls::Model) -> CompiledFunction {
    use tls::Reloc::*;
    let mut words: Vec<u32> = vec![];
    let mut relocs: Vec<CodeReloc> = vec![];
    let mut word = |w: u32, kind: Option<(RelocKind, &str, i64)>| {
        let offset = 4 * words.len() as u32;
        relocs.extend(kind.map(|(kind, symbol, addend)| CodeReloc { offset, kind, symbol: symbol.into(), addend }));
        words.push(w);
    };
    let of = |r: tls::Reloc| Some((RelocKind::Tls(r), symbol, 0));
    match model {
        tls::Model::LocalExec => {
            word(lui(AT, 0), of(MipsLeHi));
            word(daddiu(AT, AT, 0), of(MipsLeLo));
            word(RDHWR_V1_ULR, None);
            word(JR_RA, None);
            word(add(8, V0, V1, AT), None);
        }
        tls::Model::InitialExec => {
            word(add(8, T9, RA, ZERO), None);
            word(BAL_NEXT, None);
            word(NOP, None);
            // The place of the next instruction, 12 bytes from the start.
            word(lui(AT, 0), Some((RelocKind::MipsGpHi16, name, 12)));
            word(add(8, AT, AT, RA), None);
            word(daddiu(AT, AT, 0), Some((RelocKind::MipsGpLo16, name, 12)));
            word(mem(LD, AT, AT, 0), of(MipsIe));
            word(RDHWR_V1_ULR, None);
            word(JR_T9, None);
            word(add(8, V0, V1, AT), None);
        }
        tls::Model::GeneralDynamic | tls::Model::LocalDynamic => {
            let local = model == tls::Model::LocalDynamic;
            word(daddiu(SP, SP, -16), None);
            word(mem(SD, RA, SP, 8), None);
            word(mem(SD, GP, SP, 0), None);
            word(BAL_NEXT, None);
            word(NOP, None);
            word(lui(GP, 0), Some((RelocKind::MipsGpHi16, name, 20)));
            word(add(8, GP, GP, RA), None);
            word(daddiu(GP, GP, 0), Some((RelocKind::MipsGpLo16, name, 20)));
            word(mem(LD, T9, GP, 0), Some((RelocKind::MipsCall16, "__tls_get_addr", 0)));
            word(JALR_T9, None);
            word(daddiu(A0, GP, 0), of(if local { MipsLdm } else { MipsGd }));
            if local {
                word(lui(AT, 0), of(MipsDtprelHi));
                word(add(8, AT, AT, V0), None);
                word(daddiu(V0, AT, 0), of(MipsDtprelLo));
            }
            word(mem(LD, GP, SP, 0), None);
            word(mem(LD, RA, SP, 8), None);
            word(JR_RA, None);
            word(daddiu(SP, SP, 16), None);
        }
    }
    CompiledFunction { relocs, ..function(order, name.into(), &words) }
}

/// The functions of [`ryvex_codegen::tls`] that `module` calls, for the
/// code compiled on this thread ([`ryvex_codegen::pic`]).
pub fn tls_functions(order: ByteOrder, module: &ryvex_ir::Module) -> Vec<CompiledFunction> {
    let needed = tls::needed(module).into_iter();
    needed.map(|(name, symbol, model)| tls_access(order, &name, &symbol, model)).collect()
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
        // sync; lbu $2, 0($4); sync; jr $ra; nop
        assert_eq!(words(&atomic(Atomic::Load, 1)), [SYNC, 0x9082_0000, SYNC, JR_RA, NOP]);
        // sync; sd $5, 0($4)
        assert_eq!(words(&atomic(Atomic::Store, 8))[..2], [SYNC, 0xfc85_0000]);
        // ll $2, 0($4); sc $1, 0($4); lld $2, 0($4); scd $1, 0($4)
        assert_eq!(
            [mem(0x30, V0, A0, 0), mem(0x38, AT, A0, 0), mem(0x34, V0, A0, 0), mem(0x3c, AT, A0, 0)],
            [0xc082_0000, 0xe081_0000, 0xd082_0000, 0xf081_0000]
        );
        // dext $2, $2, 0, 32; jalr $t9; rdhwr $3, $29
        assert_eq!([dext32(V0, V0), JALR_T9, RDHWR_V1_ULR], [0x7c42_f803, 0x0320_f809, 0x7c03_e83b]);
    }

    /// The same words in the other order of bytes, but where the place of
    /// a narrow value in its word depends on that order.
    #[test]
    fn big_endian() {
        for name in ["__ryvex_atomic_cas_4", "__ryvex_thread_spawn", "__ryvex_thread_map"] {
            let little = helper(name).unwrap();
            let big = helper_in(ByteOrder::Big, name).unwrap();
            let swapped: Vec<u8> = little.code.chunks(4).flat_map(|c| [c[3], c[2], c[1], c[0]]).collect();
            assert_eq!(big.code, swapped, "{name}");
        }
        let big = atomic_in(ByteOrder::Big, Atomic::Swap, 1);
        assert_eq!(big.code.len(), atomic(Atomic::Swap, 1).code.len() + 4);
    }

    #[test]
    fn threads() {
        let w = |name: &str| words(&helper(name).unwrap());
        // daddiu $2, $0, 5194; syscall; dsubu $1, $0, $2; movn $2, $1, $7
        assert_eq!(w("__ryvex_thread_futex")[..4], [0x6402_144a, SYSCALL, 0x0002_082f, 0x0027_100b]);
        assert_eq!(w("__ryvex_thread_self"), [RDHWR_V1_ULR, 0x0060_1025, JR_RA, NOP]);
        let spawn = w("__ryvex_thread_spawn");
        // lui $4, 0x2d; ori $4, $4, 0xf00; daddiu $2, $0, 5055
        assert_eq!(spawn[4..8], [0x3c04_002d, 0x3484_0f00, 0x6406_0000, 0x6402_13bf]);
        assert!(helper("__ryvex_thread_other").is_none());
    }
}
