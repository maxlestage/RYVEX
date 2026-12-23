//! Small functions written directly in machine code, for what the IR has no
//! instruction for: the atomic operations on memory and the functions of
//! threads of [`ryvex_codegen::threads`]. [`crate::compile_executable`]
//! adds those a module calls to its executable. They open no window: they
//! work in that of their caller, on `%o0` to `%o5` and `%g1` to `%g5`,
//! which a call may overwrite, and return with `retl`. [`tls_access`] is the
//! address of a thread-local variable, in each model of ELF
//! ([`ryvex_codegen::tls`]), which opens a window for its calls.
//!
//! The atomic operations are loops of `casx` on 8 bytes and `cas` on 4,
//! between two `membar` of the four orders; on 1 and 2 bytes, which SPARC
//! cannot compare and swap, the loop works on the aligned word that holds
//! them and leaves its other bytes as they are. Loads and stores are plain
//! ones between two `membar`. All have the ordering of sequential
//! consistency, whatever ordering the program asked for (Linux runs SPARC
//! V9 in total store order, where the barrier that counts is the one after
//! a store). Operands and results are 64-bit integers; an operation on 1, 2
//! or 4 bytes reads the low bytes of its operands and clears the bits above
//! its result.
//!
//! The thread pointer is `%g7`, which the ABI keeps for it. The system
//! calls are those of SPARC64 Linux (`ta 0x6d`, the number in `%g1`): an
//! error comes back as its positive number with the carry of `%xcc` set,
//! and is made negative here. `clone` takes `tls` before `ctid`, gives its
//! result in `%o0` to both threads and tells them apart in `%o1`, 1 in the
//! new thread and 0 in the other.

use crate::inst::{BIAS, GOT_SYMBOL, MIN_FRAME, SYSCALL, TRAP};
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

const G0: u8 = 0;
const G1: u8 = 1;
const G2: u8 = 2;
const G3: u8 = 3;
const G5: u8 = 5;
/// The thread pointer.
pub const G7: u8 = 7;
const O0: u8 = 8;
const O1: u8 = 9;
const O2: u8 = 10;
const O3: u8 = 11;
const O4: u8 = 12;
const O5: u8 = 13;
const FP: u8 = 30;

const NOP: u32 = 0x0100_0000;
/// `retl`: `jmpl %o7 + 8, %g0`.
const RETL: u32 = 0x81c3_e008;
/// `membar #LoadLoad | #StoreLoad | #LoadStore | #StoreStore`.
const MEMBAR: u32 = 0x8143_e00f;
/// `membar #StoreStore`.
const MEMBAR_STORES: u32 = 0x8143_e008;
/// `call %g2`: `jmpl %g2, %o7`.
const CALL_G2: u32 = 0x9fc0_8000;

const ADD: u32 = 0x00;
const AND: u32 = 0x01;
const OR: u32 = 0x02;
const XOR: u32 = 0x03;
const SUB: u32 = 0x04;
const ANDN: u32 = 0x05;
const SUBCC: u32 = 0x14;
const SLLX: u32 = 0x25;
const SRL: u32 = 0x26;
const SRLX: u32 = 0x26;
const MOVCC: u32 = 0x2c;

/// The conditions of `%xcc`.
const C_NE: u32 = 9;
const C_E: u32 = 1;
const C_CS: u32 = 5;
const C_ALWAYS: u32 = 8;

/// `op3 rs1, rs2, rd`.
fn rr(op3: u32, rd: u8, rs1: u8, rs2: u8) -> u32 {
    0x8000_0000 | (rd as u32) << 25 | op3 << 19 | (rs1 as u32) << 14 | rs2 as u32
}

/// `op3 rs1, imm, rd`, with 13 signed bits.
fn ri(op3: u32, rd: u8, rs1: u8, imm: i32) -> u32 {
    debug_assert!((-4096..4096).contains(&imm), "immediate {imm}");
    0x8000_0000 | (rd as u32) << 25 | op3 << 19 | (rs1 as u32) << 14 | 0x2000 | (imm as u32 & 0x1fff)
}

/// `mov rs, rd`.
fn mov(rd: u8, rs: u8) -> u32 {
    rr(OR, rd, G0, rs)
}

/// `mov imm, rd`.
fn movi(rd: u8, imm: i32) -> u32 {
    ri(OR, rd, G0, imm)
}

/// `cmp a, b`: `subcc a, b, %g0`.
fn cmp(a: u8, b: u8) -> u32 {
    rr(SUBCC, G0, a, b)
}

/// `sllx` or `srlx rs1, rs2, rd`: on 64 bits, by the 6 low bits of `rs2`.
fn shiftx(op3: u32, rd: u8, rs1: u8, rs2: u8) -> u32 {
    rr(op3, rd, rs1, rs2) | 0x1000
}

/// `sllx rs1, count, rd`.
fn sllx_imm(rd: u8, rs1: u8, count: u32) -> u32 {
    ri(SLLX, rd, rs1, count as i32) | 0x1000
}

/// A load or a store of format 3: `op3 [base], rd` (`[base + %g0]`).
fn mem(op3: u32, rd: u8, base: u8) -> u32 {
    0xc000_0000 | (rd as u32) << 25 | op3 << 19 | (base as u32) << 14
}

/// The load of `size` bytes that clears the bits above them: `ldub`,
/// `lduh`, `lduw`, `ldx`.
fn load_op(size: u32) -> u32 {
    match size {
        1 => 0x01,
        2 => 0x02,
        4 => 0x00,
        _ => 0x0b,
    }
}

/// `stb`, `sth`, `stw`, `stx`.
fn store_op(size: u32) -> u32 {
    match size {
        1 => 0x05,
        2 => 0x06,
        4 => 0x04,
        _ => 0x0e,
    }
}

/// `cas` or `casx [rs1], rs2, rd`: compares the word or the doubleword at
/// `rs1` with `rs2` and, if they are equal, writes `rd` there; `rd` gets
/// what memory held (a word with the bits above it clear).
fn cas(size: u32, rd: u8, rs1: u8, rs2: u8) -> u32 {
    let op3 = if size == 8 { 0x3e } else { 0x3c };
    // The space of addresses of the program, `ASI_PRIMARY`.
    0xc000_0000 | (rd as u32) << 25 | op3 << 19 | (rs1 as u32) << 14 | 0x80 << 5 | rs2 as u32
}

/// A branch on `%xcc`, predicted taken, to `words` instructions from it.
fn bp(cond: u32, words: i32) -> u32 {
    cond << 25 | 0x0068_0000 | (words as u32 & 0x7_ffff)
}

/// `brnz,pt rs1`, to `words` instructions from it.
fn brnz(rs1: u8, words: i32) -> u32 {
    let w = words as u32;
    5 << 25 | 0x00c8_0000 | (w & 0xc000) << 6 | (rs1 as u32) << 14 | (w & 0x3fff)
}

/// `mov<cond> %xcc, rs2, rd`.
fn movcc(cond: u32, rd: u8, rs2: u8) -> u32 {
    0x8000_0000 | (rd as u32) << 25 | MOVCC << 19 | 0x4_0000 | cond << 14 | 0x1000 | rs2 as u32
}

/// `mov<cond> %xcc, imm, rd`, with 11 signed bits.
fn movcc_imm(cond: u32, rd: u8, imm: i32) -> u32 {
    0x8000_0000 | (rd as u32) << 25 | MOVCC << 19 | 0x4_0000 | cond << 14 | 0x3000 | (imm as u32 & 0x7ff)
}

/// `sethi %hi(x), rd`.
fn sethi(rd: u8, x: u32) -> u32 {
    (rd as u32) << 25 | 0x0100_0000 | x >> 10
}

fn function(name: String, words: &[u32]) -> CompiledFunction {
    let code = words.iter().flat_map(|w| w.to_be_bytes()).collect();
    CompiledFunction { name, linkage: Linkage::Local, code, relocs: vec![], align: 4, thumb: false }
}

/// The helper of an atomic operation on `size` bytes (1, 2, 4 or 8), named
/// by [`atomic_name`].
pub fn atomic(op: Atomic, size: u32) -> CompiledFunction {
    assert!(matches!(size, 1 | 2 | 4 | 8) || op == Atomic::Fence, "an atomic operation on {size} bytes");
    let words = match op {
        Atomic::Load => vec![MEMBAR, mem(load_op(size), O0, O0), MEMBAR, RETL, NOP],
        Atomic::Store => vec![MEMBAR, mem(store_op(size), O1, O0), MEMBAR, RETL, NOP],
        Atomic::Fence => vec![MEMBAR, RETL, NOP],
        _ if size < 4 => narrow(op, size),
        _ => wide(op, size),
    };
    function(atomic_name(op, size), &words)
}

/// On 4 and 8 bytes: o0 the address, o1 and o2 the operands, o3 what
/// memory held, o4 what is written.
fn wide(op: Atomic, size: u32) -> Vec<u32> {
    let load = load_op(size);
    let mut w = vec![];
    match op {
        Atomic::Swap | Atomic::Add => {
            let new = if op == Atomic::Swap { mov(O4, O1) } else { rr(ADD, O4, O3, O1) };
            w.extend([
                MEMBAR,
                mem(load, O3, O0),
                new,
                cas(size, O4, O0, O3),
                cmp(O3, O4),
                bp(C_NE, -4),
                NOP,
                MEMBAR,
                mov(O0, O3),
            ]);
        }
        _ => {
            if size == 4 {
                // `cas` gives the word with the bits above it clear: so
                // here, for the comparison.
                w.push(ri(SRL, O1, O1, 0));
            }
            w.extend([
                MEMBAR,
                cas(size, O2, O0, O1),
                MEMBAR,
                cmp(O2, O1),
                mov(O0, O2),
                movi(O1, 0),
                movcc_imm(C_E, O1, 1),
            ]);
        }
    }
    w.extend([RETL, NOP]);
    w
}

/// On 1 and 2 bytes, through the aligned word that holds them: g1 its
/// address, g2 the place of the value in it (in bits, from the low end of
/// the big-endian word), g3 the mask of the value, g5 and o2 the operands
/// in their place, o3 the word memory held, o4 the word written.
fn narrow(op: Atomic, size: u32) -> Vec<u32> {
    let mut w = vec![ri(AND, G1, O0, -4), ri(AND, G2, O0, 3), ri(XOR, G2, G2, 4 - size as i32), sllx_imm(G2, G2, 3)];
    if size == 1 {
        w.push(movi(G3, 0xff));
    } else {
        w.extend([sethi(G3, 0xffff), ri(OR, G3, G3, 0x3ff)]);
    }
    w.extend([shiftx(SLLX, G3, G3, G2), shiftx(SLLX, G5, O1, G2)]);
    if op != Atomic::Add {
        w.push(rr(AND, G5, G5, G3));
    }
    if op == Atomic::CompareSwap {
        w.extend([shiftx(SLLX, O2, O2, G2), rr(AND, O2, O2, G3)]);
    }
    w.push(MEMBAR);
    match op {
        Atomic::Swap => w.extend([
            mem(0x00, O3, G1),
            rr(ANDN, O4, O3, G3),
            rr(OR, O4, O4, G5),
            cas(4, O4, G1, O3),
            cmp(O3, O4),
            bp(C_NE, -5),
            NOP,
        ]),
        Atomic::Add => w.extend([
            mem(0x00, O3, G1),
            rr(ADD, O4, O3, G5),
            rr(AND, O4, O4, G3),
            rr(ANDN, O5, O3, G3),
            rr(OR, O4, O4, O5),
            cas(4, O4, G1, O3),
            cmp(O3, O4),
            bp(C_NE, -7),
            NOP,
        ]),
        _ => w.extend([
            mem(0x00, O3, G1),
            rr(AND, O4, O3, G3),
            cmp(O4, G5),
            bp(C_NE, 11), // to the failure
            NOP,
            rr(ANDN, O4, O3, G3),
            rr(OR, O4, O4, O2),
            cas(4, O4, G1, O3),
            cmp(O3, O4),
            bp(C_NE, -9),
            NOP,
            movi(O1, 1),
            bp(C_ALWAYS, 3),
            NOP,
            movi(O1, 0),
        ]),
    }
    w.extend([MEMBAR, rr(AND, O0, O3, G3), shiftx(SRLX, O0, O0, G2), RETL, NOP]);
    w
}

/// The system call `nr`, with its arguments where the system takes them:
/// an error, which comes with the carry set, is given back negative.
fn syscall_words(nr: i32) -> [u32; 6] {
    [movi(G1, nr), SYSCALL, rr(SUB, G1, G0, O0), movcc(C_CS, O0, G1), RETL, NOP]
}

/// The bytes of the first frame of the new thread: the place where the
/// system saves its window and that of the parameters of its callee, on
/// a multiple of 16.
const FIRST_FRAME: i32 = (MIN_FRAME as i32 + 15) & !15;

/// `__ryvex_thread_spawn(stack_top, entry, arg, tls, ctid)`: `clone`
/// (flags, stack, parent's tid, tls, ctid). The new thread keeps the
/// global registers: the entry and its argument go there (`%g2`, `%g3`).
/// Its stack pointer is the one given (with the bias), below a first
/// frame; Linux moves it lower still, below a copy of the frame of the
/// caller, which qemu does not. It calls the entry, then ends with
/// `exit`.
fn spawn_words() -> Vec<u32> {
    let flags = ryvex_codegen::threads::CLONE_FLAGS;
    vec![
        mov(G2, O1), // the entry
        mov(G3, O2), // its argument
        ri(ADD, O1, O0, -(FIRST_FRAME + BIAS)),
        sethi(O0, flags),
        ri(OR, O0, O0, (flags & 0x3ff) as i32),
        movi(O2, 0), // no parent's tid
        movi(G1, 217),
        SYSCALL,
        bp(C_CS, 6), // to the error
        NOP,
        brnz(O1, 7), // to the new thread
        NOP,
        RETL,
        NOP,
        rr(SUB, O0, G0, O0),
        RETL,
        NOP,
        // The new thread: no frame before this one.
        movi(FP, 0),
        mov(O0, G3),
        CALL_G2,
        NOP,
        movi(O0, 0),
        movi(G1, 1), // exit, of this thread
        SYSCALL,
        TRAP,
    ]
}

/// The functions of [`ryvex_codegen::threads`] in the machine code of
/// SPARC64 Linux, if `name` is one.
pub fn helper(name: &str) -> Option<CompiledFunction> {
    if let Some((op, size)) = ryvex_codegen::threads::atomic_of_name(name) {
        let op = *Atomic::ALL.iter().find(|a| a.name() == op)?;
        return Some(atomic(op, size));
    }
    let words = match name.strip_prefix("__ryvex_thread_")? {
        "self" => vec![mov(O0, G7), RETL, NOP],
        "set_self" => vec![mov(G7, O0), movi(O0, 0), RETL, NOP],
        "spawn" => spawn_words(),
        "futex" => syscall_words(142).to_vec(),
        "map" => {
            // mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0),
            // MAP_NORESERVE being 0x40 on SPARC.
            let mut w = vec![mov(O1, O0), movi(O0, 0), movi(O2, 3), movi(O3, 0x62), movi(O4, -1), movi(O5, 0)];
            w.extend(syscall_words(71));
            w
        }
        "protect" => syscall_words(74).to_vec(),
        "yield" => syscall_words(245).to_vec(),
        "affinity" => syscall_words(260).to_vec(),
        // The stores before it are seen before those after it.
        "publish" => vec![MEMBAR_STORES, RETL, NOP],
        _ => return None,
    };
    Some(function(name.into(), &words))
}

const O7: u8 = 15;
const SP: u8 = 14;
const L0: u8 = 16;
const L1: u8 = 17;
const I0: u8 = 24;
const CALL: u32 = 0x4000_0000;
/// `rd %pc, rd`, `save`, `restore`, `ldx [rs1 + rs2]`, `ret`.
const RD_PC: u32 = 0x8141_4000;
const SAVE: u32 = 0x3c;
const RET: u32 = 0x81c7_e008;
const RESTORE: u32 = 0x81e8_0000;
const LDX: u32 = 0x0b;

/// What fills an instruction in: a relocation, its symbol and its addend.
type Filled<'a> = Option<(RelocKind, &'a str, i64)>;

/// A function `name() -> ptr` that gives the address, in the running thread,
/// of the thread-local variable `symbol`, in a model of
/// [`ryvex_codegen::tls`], with the instructions and the relocations of
/// clang, which a linker relaxes: local-exec, an offset added to the thread
/// pointer; initial-exec, the same read from the global offset table, whose
/// address is computed from that of an instruction; the dynamic models, the
/// entries of the table that describe the variable, or the block of its
/// module, given to `__tls_get_addr`, and for local-dynamic the offset in
/// the block added.
pub fn tls_access(name: &str, symbol: &str, model: tls::Model) -> CompiledFunction {
    use tls::Reloc::*;
    let mut words: Vec<u32> = vec![];
    let mut relocs: Vec<CodeReloc> = vec![];
    let mut word = |w: u32, kind: Filled| {
        let offset = 4 * words.len() as u32;
        relocs.extend(kind.map(|(kind, symbol, addend)| CodeReloc { offset, kind, symbol: symbol.into(), addend }));
        words.push(w);
    };
    let of = |r: tls::Reloc| Some((RelocKind::Tls(r), symbol, 0));
    // The address of the global offset table in `got`, by way of `place`.
    let table = |word: &mut dyn FnMut(u32, Filled), got: u8, place: u8| {
        word(RD_PC | (place as u32) << 25, None);
        word(sethi(got, 0), Some((RelocKind::SparcPc22, GOT_SYMBOL, 4)));
        word(ri(OR, got, got, 0), Some((RelocKind::SparcPc10, GOT_SYMBOL, 8)));
        word(rr(ADD, got, got, place), None);
    };
    match model {
        tls::Model::LocalExec => {
            word(sethi(O0, 0), of(SparcLeHix22));
            word(ri(XOR, O0, O0, 0), of(SparcLeLox10));
            word(RETL, None);
            word(rr(ADD, O0, G7, O0), None);
        }
        tls::Model::InitialExec => {
            table(&mut word, O0, O1);
            word(sethi(O1, 0), of(SparcIeHi22));
            word(ri(ADD, O1, O1, 0), of(SparcIeLo10));
            // ldx [%o0 + %o1], %o0
            word(mem(LDX, O0, O0) | O1 as u32, of(SparcIeLdx));
            word(rr(ADD, O0, G7, O0), of(SparcIeAdd));
            word(RETL, None);
            word(NOP, None);
        }
        tls::Model::GeneralDynamic | tls::Model::LocalDynamic => {
            let local = model == tls::Model::LocalDynamic;
            let (high, low, sum, call) = if local {
                (SparcLdmHi22, SparcLdmLo10, SparcLdmAdd, SparcLdmCall)
            } else {
                (SparcGdHi22, SparcGdLo10, SparcGdAdd, SparcGdCall)
            };
            word(ri(SAVE, SP, SP, -(MIN_FRAME as i32)), None);
            table(&mut word, L0, O7);
            word(sethi(L1, 0), of(high));
            word(ri(ADD, L1, L1, 0), of(low));
            word(rr(ADD, O0, L0, L1), of(sum));
            word(CALL, of(call));
            word(NOP, None);
            if local {
                word(sethi(L1, 0), of(SparcLdoHix22));
                word(ri(XOR, L1, L1, 0), of(SparcLdoLox10));
                word(rr(ADD, I0, O0, L1), of(SparcLdoAdd));
            } else {
                word(mov(I0, O0), None);
            }
            word(RET, None);
            word(RESTORE, None);
        }
    }
    CompiledFunction { relocs, ..function(name.into(), &words) }
}

/// The functions of [`ryvex_codegen::tls`] that `module` calls, for the
/// code compiled on this thread ([`ryvex_codegen::pic`]).
pub fn tls_functions(module: &ryvex_ir::Module) -> Vec<CompiledFunction> {
    tls::needed(module).into_iter().map(|(name, symbol, model)| tls_access(&name, &symbol, model)).collect()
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
        f.code.chunks(4).map(|c| u32::from_be_bytes(c.try_into().unwrap())).collect()
    }

    /// The words an assembler gives for the same instructions.
    #[test]
    fn encodings() {
        // membar 15; ldub [%o0], %o0; membar 15; retl; nop
        assert_eq!(words(&atomic(Atomic::Load, 1)), [MEMBAR, 0xd00a_0000, MEMBAR, RETL, NOP]);
        // casx [%o0], %o3, %o4; cas [%g1], %o3, %o4
        assert_eq!([cas(8, O4, O0, O3), cas(4, O4, G1, O3)], [0xd9f2_100b, 0xd9e0_500b]);
        // stx %o1, [%o0]; mov %g7, %o0; mov %o0, %g7
        assert_eq!([mem(store_op(8), O1, O0), mov(O0, G7), mov(G7, O0)], [0xd272_0000, 0x9010_0007, 0x8e10_0008]);
        // move %xcc, 1, %o1; movcs %xcc, %g1, %o0
        assert_eq!([movcc_imm(C_E, O1, 1), movcc(C_CS, O0, G1)], [0x9364_7001, 0x9165_5001]);
    }

    #[test]
    fn threads() {
        let w = |name: &str| words(&helper(name).unwrap());
        // mov 142, %g1; ta 0x6d; sub %g0, %o0, %g1; movcs %xcc, %g1, %o0; retl; nop
        assert_eq!(w("__ryvex_thread_futex"), [0x8210_208e, SYSCALL, 0x8220_0008, 0x9165_5001, RETL, NOP]);
        let spawn = w("__ryvex_thread_spawn");
        // add %o0, -2223, %o1; sethi %hi(0x2d0f00), %o0; or %o0, 0x300, %o0
        assert_eq!(spawn[2..5], [0x9202_3751, 0x1100_0b43, 0x9012_2300]);
        assert_eq!(FIRST_FRAME, 176);
        assert!(helper("__ryvex_thread_other").is_none());
    }
}
