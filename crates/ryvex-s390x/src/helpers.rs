//! The functions of [`ryvex_codegen::threads`] in the machine code of
//! s390x Linux: what a module that runs in several threads calls for its
//! atomic operations, its thread pointer and the system calls of its
//! threads. [`compile_executable`](crate::compile_executable) adds those
//! the module calls. They follow the convention of the ELF ABI (arguments
//! from `%r2`, the result in `%r2`, a second one in `%r3`) and give back
//! `%r6` and above as they found them.
//!
//! The operations that read and write are loops of `cs` / `csg` (compare
//! and swap), which serialize the processor; on 1 and 2 bytes, which they
//! do not know, the loop works on the aligned 4-byte word that holds them
//! (big-endian: the first byte is the high one) and leaves its other bytes
//! as they are. Loads are plain ones: z/Architecture keeps loads in order
//! with loads and stores with stores, and only lets a load pass a store
//! before it, which `bcr 14, 0` after each atomic store forbids. So all
//! are sequentially consistent, whatever order the program asked for.
//! Operands and results are 64-bit integers; an operation on 1, 2 or 4
//! bytes reads the low bytes of its operands and clears the bits above its
//! result.
//!
//! [`tls_access`] is the address of a thread-local variable, in each model of
//! ELF ([`ryvex_codegen::tls`]).
//!
//! The thread pointer is held in the access registers `%a0` (its high 32
//! bits) and `%a1` (its low ones), as for the threads of the C library.

use ryvex_codegen::threads::{self, CLONE_FLAGS};
use ryvex_codegen::{CodeReloc, CompiledFunction, Error, RelocKind, Result, tls};
use ryvex_ir::Linkage;

const R0: u8 = 0;
const R1: u8 = 1;
const R2: u8 = 2;
const R3: u8 = 3;
const R4: u8 = 4;
const R5: u8 = 5;
const R6: u8 = 6;
const R7: u8 = 7;
const R12: u8 = 12;
const RA: u8 = 14;
const SP: u8 = 15;

/// The masks of `brc` after a comparison or a `cs`: equal (or swapped),
/// and not.
const EQ: u8 = 8;
const NE: u8 = 7;
/// After `cs`: the memory did not hold the value compared.
const MISSED: u8 = 4;

/// Machine code, written instruction by instruction.
#[derive(Default)]
struct Code(Vec<u8>);

impl Code {
    fn rr(&mut self, op: u8, r1: u8, r2: u8) -> &mut Self {
        self.0.extend([op, r1 << 4 | r2]);
        self
    }

    fn rre(&mut self, op: u16, r1: u8, r2: u8) -> &mut Self {
        self.0.extend(op.to_be_bytes());
        self.0.extend([0, r1 << 4 | r2]);
        self
    }

    /// The forms of 16 bits of immediate (`lghi`, `nill`, `brc`...).
    fn ri(&mut self, op: u8, op2: u8, r1: u8, imm: i16) -> &mut Self {
        self.0.extend([op, r1 << 4 | op2]);
        self.0.extend(imm.to_be_bytes());
        self
    }

    /// The forms of 32 bits of immediate (`llilf`, `xilf`).
    fn ril(&mut self, op2: u8, r1: u8, imm: u32) -> &mut Self {
        self.0.extend([0xc0, r1 << 4 | op2]);
        self.0.extend(imm.to_be_bytes());
        self
    }

    /// A register and an address of 12 bits of displacement (`st`, `la`),
    /// or two registers and one (`cs`, as `r3` in place of the index).
    fn rx(&mut self, op: u8, r1: u8, r3: u8, base: u8, d: u16) -> &mut Self {
        self.0.extend([op, r1 << 4 | r3, base << 4 | (d >> 8) as u8, d as u8]);
        self
    }

    /// The forms of 20 bits of displacement: `0xe3` (`lg`, `stg`...) with
    /// an index, here none, `0xeb` (`csg`, `sllg`, `stmg`...) with a second
    /// register.
    fn rxy(&mut self, family: u8, op: u8, r1: u8, r3: u8, base: u8, d: i32) -> &mut Self {
        let d = d as u32;
        self.0.extend([family, r1 << 4 | r3, base << 4 | (d >> 8 & 0xf) as u8, d as u8, (d >> 12) as u8, op]);
        self
    }

    fn lgr(&mut self, r1: u8, r2: u8) -> &mut Self {
        self.rre(0xb904, r1, r2)
    }

    fn lghi(&mut self, r1: u8, imm: i16) -> &mut Self {
        self.ri(0xa7, 0x9, r1, imm)
    }

    fn lg(&mut self, r1: u8, base: u8, d: i32) -> &mut Self {
        self.rxy(0xe3, 0x04, r1, 0, base, d)
    }

    fn stg(&mut self, r1: u8, base: u8, d: i32) -> &mut Self {
        self.rxy(0xe3, 0x24, r1, 0, base, d)
    }

    /// `brc mask`, `halfwords` from here.
    fn brc(&mut self, mask: u8, halfwords: i16) -> &mut Self {
        self.ri(0xa7, 0x4, mask, halfwords)
    }

    /// `sllg` (or with `right`, `srlg`) `r1, r3, d(base)`.
    fn shift(&mut self, right: bool, r1: u8, r3: u8, base: u8, d: i32) -> &mut Self {
        self.rxy(0xeb, if right { 0x0c } else { 0x0d }, r1, r3, base, d)
    }

    /// `cs` / `csg r1, r3, 0(base)`.
    fn cs(&mut self, size: u32, r1: u8, r3: u8, base: u8) -> &mut Self {
        if size == 8 { self.rxy(0xeb, 0x30, r1, r3, base, 0) } else { self.rx(0xba, r1, r3, base, 0) }
    }

    /// The register `r` cut to its low 4 bytes (`llgfr`), or left whole.
    fn result(&mut self, size: u32, r: u8) -> &mut Self {
        match size {
            8 if r == R2 => self,
            8 => self.lgr(R2, r),
            _ => self.rre(0xb916, R2, r),
        }
    }

    /// `bcr 14, 0`: the serialization of the processor, a full barrier.
    fn serialize(&mut self) -> &mut Self {
        self.rr(0x07, 14, 0)
    }

    /// `br %r14`.
    fn ret(&mut self) -> &mut Self {
        self.rr(0x07, 15, RA)
    }

    fn svc(&mut self, nr: u8) -> &mut Self {
        self.0.extend([0x0a, nr]);
        self
    }
}

fn function(name: &str, code: Code) -> CompiledFunction {
    CompiledFunction {
        name: name.into(),
        linkage: Linkage::Local,
        code: code.0,
        relocs: vec![],
        align: 8,
        thumb: false,
    }
}

/// An operation on 1 or 2 bytes, in the aligned word that holds them:
/// `%r2` the address of the word, `%r1` the place of the value in it, in
/// bits, `%r5` the bits of the value in the word, `%r7` the others, `%r3`
/// and `%r4` the operands moved to their place; `%r0` the word read,
/// `%r6` the word to write.
fn narrow(c: &mut Code, op: &str, size: u32) {
    c.rxy(0xeb, 0x24, R6, R7, SP, 48); // stmg %r6, %r7, 48(%r15)
    c.lghi(R1, 3).rre(0xb980, R1, R2); // ngr %r1, %r2
    c.ril(0x7, R1, 4 - size); // xilf %r1: the first byte is the high one
    c.shift(false, R1, R1, 0, 3);
    c.ri(0xa5, 0x7, R2, -4); // nill %r2, 0xfffc
    if size == 1 {
        c.lghi(R5, 0xff);
    } else {
        c.ri(0xa5, 0xf, R5, -1); // llill %r5, 0xffff
    }
    c.shift(false, R5, R5, R1, 0);
    c.lghi(R7, -1).rre(0xb982, R7, R5); // xgr %r7, %r5
    c.shift(false, R3, R3, R1, 0).rre(0xb980, R3, R5);
    if op == "cas" {
        c.shift(false, R4, R4, R1, 0).rre(0xb980, R4, R5);
    }
    c.rx(0x58, R0, 0, R2, 0); // l %r0, 0(%r2)
    match op {
        "swap" => {
            c.lgr(R6, R0).rre(0xb980, R6, R7).rre(0xb981, R6, R3); // ogr %r6, %r3
            c.cs(4, R0, R6, R2).brc(MISSED, -8);
        }
        "add" => {
            c.lgr(R6, R0).rre(0xb908, R6, R3).rre(0xb980, R6, R5); // agr, ngr
            c.lgr(R4, R0).rre(0xb980, R4, R7).rre(0xb981, R6, R4);
            c.cs(4, R0, R6, R2).brc(MISSED, -14);
        }
        _ => {
            c.lgr(R6, R0).rre(0xb980, R6, R5);
            c.rre(0xb920, R6, R3).brc(NE, 16); // cgr %r6, %r3: to the failure
            c.lgr(R6, R0).rre(0xb980, R6, R7).rre(0xb981, R6, R4);
            c.cs(4, R0, R6, R2).brc(MISSED, -16);
            c.lghi(R3, 1).brc(15, 4);
            c.lghi(R3, 0);
        }
    }
    c.rre(0xb980, R0, R5).shift(true, R2, R0, R1, 0);
    c.rxy(0xeb, 0x04, R6, R7, SP, 48); // lmg %r6, %r7, 48(%r15)
}

/// The atomic operation `op` on `size` bytes: the address in `%r2`, the
/// operands in `%r3` and `%r4`, the result in `%r2` (and whether it wrote,
/// for `cas`, in `%r3`).
fn atomic(name: &str, op: &str, size: u32) -> CompiledFunction {
    let mut c = Code::default();
    match op {
        "fence" => {
            c.serialize();
        }
        "load" => {
            let op = match size {
                1 => 0x90, // llgc
                2 => 0x91, // llgh
                4 => 0x16, // llgf
                _ => 0x04, // lg
            };
            c.rxy(0xe3, op, R2, 0, R2, 0);
        }
        "store" => {
            match size {
                1 => c.rx(0x42, R3, 0, R2, 0), // stc
                2 => c.rx(0x40, R3, 0, R2, 0), // sth
                4 => c.rx(0x50, R3, 0, R2, 0), // st
                _ => c.stg(R3, R2, 0),
            };
            c.serialize();
        }
        _ if size < 4 => narrow(&mut c, op, size),
        "swap" => {
            // The loop of one `cs`, which reloads `%r0` when it fails.
            if size == 8 {
                c.lg(R0, R2, 0)
            } else {
                c.rx(0x58, R0, 0, R2, 0)
            };
            c.cs(size, R0, R3, R2).brc(MISSED, if size == 8 { -3 } else { -2 });
            c.result(size, R0);
        }
        "add" => {
            if size == 8 {
                c.lg(R0, R2, 0).lgr(R1, R0).rre(0xb908, R1, R3).cs(8, R0, R1, R2).brc(MISSED, -7);
            } else {
                c.rx(0x58, R0, 0, R2, 0).rr(0x18, R1, R0).rr(0x1a, R1, R3).cs(4, R0, R1, R2).brc(MISSED, -4);
            }
            c.result(size, R0);
        }
        _ => {
            c.lgr(R0, R3).cs(size, R0, R4, R2);
            c.lghi(R3, 1).brc(EQ, 4).lghi(R3, 0);
            c.result(size, R0);
        }
    }
    c.ret();
    function(name, c)
}

/// `__ryvex_thread_spawn(stack_top, entry, arg, tls, ctid)`: `clone`
/// (stack, flags, parent's tid, ctid, tls: s390 has the first two
/// swapped). The entry and its argument are written at the top of the new
/// stack, below which the new thread starts with the 160 bytes a caller
/// keeps for its callee and no frame before; it takes them from there.
fn spawn(name: &str) -> CompiledFunction {
    let mut c = Code::default();
    c.stg(R3, R2, -16).stg(R4, R2, -8); // the entry, its argument
    c.stg(R6, SP, 48); // given back
    c.lgr(R1, R5).lgr(R5, R6).lgr(R6, R1);
    c.ri(0xa7, 0xb, R2, -176); // aghi %r2, -176
    c.lghi(R0, 0).stg(R0, R2, 0);
    c.ril(0xf, R3, CLONE_FLAGS); // llilf %r3
    c.lghi(R4, 0); // no parent's tid
    c.svc(120); // clone
    c.rre(0xb902, R2, R2).brc(EQ, 6); // ltgr %r2, %r2: to the new thread
    c.lg(R6, SP, 48).ret();
    // The new thread, on its stack.
    c.lg(R1, SP, 160).lg(R2, SP, 168);
    c.rr(0x0d, RA, R1); // basr %r14, %r1
    c.lghi(R2, 0).svc(1); // exit, of this thread
    c.0.extend([0, 0]); // an instruction that does not exist
    function(name, c)
}

/// The function `name` of [`ryvex_codegen::threads`], if it is one.
pub fn helper(name: &str) -> Option<CompiledFunction> {
    if let Some((op, size)) = threads::atomic_of_name(name) {
        return Some(atomic(name, op, size));
    }
    let mut c = Code::default();
    match name.strip_prefix("__ryvex_thread_")? {
        "self" => {
            c.rre(0xb24f, R2, 0).shift(false, R2, R2, 0, 32).rre(0xb24f, R2, 1); // ear %r2, %a0 / %a1
        }
        "set_self" => {
            c.rre(0xb24e, 1, R2).shift(true, R1, R2, 0, 32).rre(0xb24e, 0, R1); // sar %a1, %a0
            c.lghi(R2, 0);
        }
        "spawn" => return Some(spawn(name)),
        "futex" => {
            c.svc(238);
        }
        "map" => {
            // mmap of s390, which reads its six arguments from memory: here
            // the place the caller keeps for this function's registers.
            // (0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0)
            c.lghi(R0, 0).stg(R0, SP, 16).stg(R2, SP, 24);
            c.lghi(R0, 3).stg(R0, SP, 32);
            c.ri(0xa5, 0xf, R0, 0x4022).stg(R0, SP, 40); // llill %r0, 0x4022
            c.lghi(R0, -1).stg(R0, SP, 48);
            c.lghi(R0, 0).stg(R0, SP, 56);
            c.rx(0x41, R2, 0, SP, 16); // la %r2, 16(%r15)
            c.svc(90);
        }
        "protect" => {
            c.svc(125);
        }
        "yield" => {
            c.svc(158);
        }
        "affinity" => {
            c.svc(240);
        }
        // Stores are not reordered with stores.
        "publish" => {}
        _ => return None,
    }
    c.ret();
    Some(function(name, c))
}

/// The symbol of the global offset table.
const GOT_SYMBOL: &str = "_GLOBAL_OFFSET_TABLE_";

impl Code {
    /// The thread pointer in `r`, from the access registers `%a0` and `%a1`.
    fn thread_pointer(&mut self, r: u8) -> &mut Self {
        self.rre(0xb24f, r, 0).shift(false, r, r, 0, 32).rre(0xb24f, r, 1)
    }

    /// An instruction of 6 bytes that names a place relative to itself
    /// (`larl`, `lgrl`, `brasl`), whose 4 last bytes `at` are left to fill.
    fn relative(&mut self, op: u8, op2: u8, r1: u8) -> usize {
        self.0.extend([op, r1 << 4 | op2, 0, 0, 0, 0]);
        self.0.len() - 4
    }
}

/// A function `name() -> ptr` that gives the address, in the running thread,
/// of the thread-local variable `symbol`, in a model of
/// [`ryvex_codegen::tls`], with the relocations of clang and the
/// instructions a linker relaxes: local-exec, an offset added to the thread
/// pointer; initial-exec, the same read from the global offset table; the
/// dynamic models, what `__tls_get_offset` gives for the entries of the
/// table that describe the variable, or the block of its module, whose
/// offset in the table is in `%r2` and the address of the table in `%r12`.
/// The offsets are words of 8 bytes after the code, on a multiple of 8.
pub fn tls_access(name: &str, symbol: &str, model: tls::Model) -> CompiledFunction {
    use tls::Reloc::*;
    let mut c = Code::default();
    let mut relocs: Vec<CodeReloc> = vec![];
    // The words after the code, and the fields that name them.
    let mut words: Vec<(usize, tls::Reloc)> = vec![];
    let reloc = |offset: usize, kind, symbol: &str, addend| CodeReloc {
        offset: offset as u32,
        kind,
        symbol: symbol.into(),
        addend,
    };
    match model {
        tls::Model::LocalExec => {
            c.thread_pointer(R2);
            words.push((c.relative(0xc0, 0x0, R1), S390Le)); // larl %r1
            c.rxy(0xe3, 0x08, R2, 0, R1, 0); // ag %r2, 0(%r1)
        }
        tls::Model::InitialExec => {
            c.thread_pointer(R2);
            let at = c.relative(0xc0, 0x0, R1); // larl %r1, symbol@INDNTPOFF
            relocs.push(reloc(at, RelocKind::Tls(S390Ie), symbol, 2));
            c.rxy(0xe3, 0x08, R2, 0, R1, 0); // ag %r2, 0(%r1)
        }
        tls::Model::GeneralDynamic | tls::Model::LocalDynamic => {
            let local = model == tls::Model::LocalDynamic;
            c.rxy(0xeb, 0x24, R12, SP, SP, 96); // stmg %r12, %r15, 96(%r15)
            c.ri(0xa7, 0xb, SP, -160); // aghi %r15, -160
            words.push((c.relative(0xc4, 0x8, R2), if local { S390Ldm } else { S390Gd })); // lgrl %r2
            let at = c.relative(0xc0, 0x0, R12); // larl %r12, the table
            relocs.push(reloc(at, RelocKind::S390Pc32Dbl, GOT_SYMBOL, 2));
            let at = c.relative(0xc0, 0x5, RA); // brasl %r14, __tls_get_offset@PLT
            relocs.push(reloc(at - 2, RelocKind::Tls(if local { S390LdCall } else { S390GdCall }), symbol, 0));
            relocs.push(reloc(at, RelocKind::S390Plt32Dbl, "__tls_get_offset", 2));
            if local {
                words.push((c.relative(0xc0, 0x0, R1), S390Ldo)); // larl %r1
                c.rxy(0xe3, 0x08, R2, 0, R1, 0); // ag %r2, 0(%r1)
            }
            c.thread_pointer(R0).rre(0xb908, R2, R0); // agr %r2, %r0
            c.rxy(0xeb, 0x04, R12, SP, SP, 160 + 96); // lmg %r12, %r15, 256(%r15)
        }
    }
    c.ret();
    while !c.0.len().is_multiple_of(8) {
        c.0.push(0x07); // bcr 0, %r7
    }
    for (field, kind) in words {
        // The distance from the instruction, in halfwords.
        let (at, from) = (c.0.len(), field - 2);
        c.0[field..field + 4].copy_from_slice(&(((at - from) / 2) as u32).to_be_bytes());
        c.0.extend([0; 8]);
        relocs.push(reloc(at, RelocKind::Tls(kind), symbol, 0));
    }
    relocs.sort_by_key(|r| r.offset);
    CompiledFunction { relocs, ..function(name, c) }
}

/// The functions of [`ryvex_codegen::tls`] that `module` calls, for the
/// code compiled on this thread ([`ryvex_codegen::pic`]).
pub fn tls_functions(module: &ryvex_ir::Module) -> Vec<CompiledFunction> {
    tls::needed(module).into_iter().map(|(name, symbol, model)| tls_access(&name, &symbol, model)).collect()
}

/// The atomic operations `module` calls ([`ryvex_codegen::threads::atomics`]),
/// which its object gets.
pub fn atomics(module: &ryvex_ir::Module) -> Vec<CompiledFunction> {
    threads::atomics(module).iter().filter_map(|name| helper(name)).collect()
}

/// Adds to `obj` the functions of [`ryvex_codegen::threads`] that
/// `module` calls and that it does not hold yet.
pub fn add_needed(module: &ryvex_ir::Module, obj: &mut ryvex_codegen::Object) -> Result<()> {
    for name in threads::needed(module) {
        if obj.functions.iter().any(|f| f.name == name) {
            continue;
        }
        let f = helper(&name).ok_or_else(|| Error(format!("{name} is not a function RYVEX knows")))?;
        obj.functions.push(f);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(name: &str) -> Vec<u8> {
        helper(name).unwrap().code
    }

    const BR: [u8; 2] = [0x07, 0xfe];

    /// The bytes an assembler gives for the same instructions.
    #[test]
    fn encodings() {
        // llgc %r2, 0(%r2); lg %r2, 0(%r2)
        assert_eq!(code("__ryvex_atomic_load_1"), [0xe3, 0x20, 0x20, 0x00, 0x00, 0x90, 0x07, 0xfe]);
        assert_eq!(code("__ryvex_atomic_load_8"), [0xe3, 0x20, 0x20, 0x00, 0x00, 0x04, 0x07, 0xfe]);
        // sth %r3, 0(%r2); bcr 14, 0
        assert_eq!(code("__ryvex_atomic_store_2"), [0x40, 0x30, 0x20, 0x00, 0x07, 0xe0, 0x07, 0xfe]);
        // stg %r3, 0(%r2)
        assert_eq!(code("__ryvex_atomic_store_8")[..6], [0xe3, 0x30, 0x20, 0x00, 0x00, 0x24]);
        assert_eq!(code("__ryvex_atomic_fence"), [0x07, 0xe0, 0x07, 0xfe]);
        // l %r0, 0(%r2); cs %r0, %r3, 0(%r2); jl -4; llgfr %r2, %r0
        assert_eq!(
            code("__ryvex_atomic_swap_4"),
            [
                0x58, 0x00, 0x20, 0x00, 0xba, 0x03, 0x20, 0x00, 0xa7, 0x44, 0xff, 0xfe, 0xb9, 0x16, 0x00, 0x20, 0x07,
                0xfe
            ]
        );
        // lg %r0; lgr %r1, %r0; agr %r1, %r3; csg %r0, %r1, 0(%r2); jl -14
        let add = code("__ryvex_atomic_add_8");
        assert_eq!(add[6..14], [0xb9, 0x04, 0x00, 0x10, 0xb9, 0x08, 0x00, 0x13]);
        assert_eq!(add[14..24], [0xeb, 0x01, 0x20, 0x00, 0x00, 0x30, 0xa7, 0x44, 0xff, 0xf9]);
        // lr %r1, %r0; ar %r1, %r3
        assert_eq!(code("__ryvex_atomic_add_4")[4..8], [0x18, 0x10, 0x1a, 0x13]);
        // lgr %r0, %r3; csg %r0, %r4, 0(%r2); lghi %r3, 1; je +8; lghi %r3, 0; lgr %r2, %r0
        assert_eq!(
            code("__ryvex_atomic_cas_8"),
            [
                0xb9, 0x04, 0x00, 0x03, 0xeb, 0x04, 0x20, 0x00, 0x00, 0x30, 0xa7, 0x39, 0x00, 0x01, 0xa7, 0x84, 0x00,
                0x04, 0xa7, 0x39, 0x00, 0x00, 0xb9, 0x04, 0x00, 0x20, 0x07, 0xfe
            ]
        );
        // stmg %r6, %r7, 48(%r15); lghi %r1, 3; ngr %r1, %r2; xilf %r1, 3; sllg %r1, %r1, 3; nill %r2, 0xfffc
        let narrow = code("__ryvex_atomic_swap_1");
        assert_eq!(
            narrow[..32],
            [
                0xeb, 0x67, 0xf0, 0x30, 0x00, 0x24, 0xa7, 0x19, 0x00, 0x03, 0xb9, 0x80, 0x00, 0x12, 0xc0, 0x17, 0x00,
                0x00, 0x00, 0x03, 0xeb, 0x11, 0x00, 0x03, 0x00, 0x0d, 0xa5, 0x27, 0xff, 0xfc, 0xa7, 0x59
            ]
        );
        // llill %r5, 0xffff; sllg %r5, %r5, 0(%r1); lghi %r7, -1; xgr %r7, %r5
        assert_eq!(
            code("__ryvex_atomic_add_2")[30..48],
            [
                0xa5, 0x5f, 0xff, 0xff, 0xeb, 0x55, 0x10, 0x00, 0x00, 0x0d, 0xa7, 0x79, 0xff, 0xff, 0xb9, 0x82, 0x00,
                0x75
            ]
        );
        // ngr %r0, %r5; srlg %r2, %r0, 0(%r1); lmg %r6, %r7, 48(%r15)
        assert!(narrow.ends_with(&[
            0xb9, 0x80, 0x00, 0x05, 0xeb, 0x20, 0x10, 0x00, 0x00, 0x0c, 0xeb, 0x67, 0xf0, 0x30, 0x00, 0x04, 0x07, 0xfe
        ]));
        assert!(helper("__ryvex_atomic_load_3").is_none());
    }

    /// The branches of the loops land where they should.
    #[test]
    fn the_loops_go_back_to_their_start() {
        for (name, back) in [("__ryvex_atomic_swap_2", 16), ("__ryvex_atomic_add_1", 28), ("__ryvex_atomic_cas_2", 32)]
        {
            let c = code(name);
            // The `l %r0, 0(%r2)` before the loop.
            let start = c.windows(4).position(|w| w == [0x58, 0x00, 0x20, 0x00]).unwrap() + 4;
            let jl = c.windows(2).rposition(|w| w == [0xa7, 0x44]).unwrap();
            assert_eq!(jl - start, back, "{name}");
            let off = i16::from_be_bytes([c[jl + 2], c[jl + 3]]);
            assert_eq!(off as i64 * 2, -(back as i64), "{name}");
        }
        // The failed comparison goes to `lghi %r3, 0`.
        let c = code("__ryvex_atomic_cas_1");
        let jne = c.windows(2).position(|w| w == [0xa7, 0x74]).unwrap();
        let off = i16::from_be_bytes([c[jne + 2], c[jne + 3]]) as usize * 2;
        assert_eq!(c[jne + off..jne + off + 4], [0xa7, 0x39, 0x00, 0x00]);
    }

    #[test]
    fn threads() {
        // ear %r2, %a0; sllg %r2, %r2, 32; ear %r2, %a1
        assert_eq!(
            code("__ryvex_thread_self"),
            [0xb2, 0x4f, 0x00, 0x20, 0xeb, 0x22, 0x00, 0x20, 0x00, 0x0d, 0xb2, 0x4f, 0x00, 0x21, 0x07, 0xfe]
        );
        // sar %a1, %r2; srlg %r1, %r2, 32; sar %a0, %r1; lghi %r2, 0
        assert_eq!(
            code("__ryvex_thread_set_self"),
            [
                0xb2, 0x4e, 0x00, 0x12, 0xeb, 0x12, 0x00, 0x20, 0x00, 0x0c, 0xb2, 0x4e, 0x00, 0x01, 0xa7, 0x29, 0x00,
                0x00, 0x07, 0xfe
            ]
        );
        assert_eq!(code("__ryvex_thread_futex"), [0x0a, 0xee, 0x07, 0xfe]);
        assert_eq!(code("__ryvex_thread_publish"), BR);
        // llill %r0, 0x4022; stg %r0, 40(%r15); ...; la %r2, 16(%r15); svc 90
        let map = code("__ryvex_thread_map");
        assert!(map.windows(4).any(|w| w == [0xa5, 0x0f, 0x40, 0x22]));
        assert!(map.ends_with(&[0x41, 0x20, 0xf0, 0x10, 0x0a, 90, 0x07, 0xfe]));
        let spawn = code("__ryvex_thread_spawn");
        // stg %r3, -16(%r2); ...; aghi %r2, -176; ...; llilf %r3, 0x2d0f00
        assert_eq!(spawn[..6], [0xe3, 0x30, 0x2f, 0xf0, 0xff, 0x24]);
        assert!(spawn.windows(4).any(|w| w == [0xa7, 0x2b, 0xff, 0x50]));
        assert!(spawn.windows(6).any(|w| w == [0xc0, 0x3f, 0x00, 0x2d, 0x0f, 0x00]));
        // ltgr %r2, %r2; je to the new thread, after lg %r6, 48(%r15) and br %r14
        let ltgr = spawn.windows(4).position(|w| w == [0xb9, 0x02, 0x00, 0x22]).unwrap();
        assert_eq!(spawn[ltgr + 4..ltgr + 8], [0xa7, 0x84, 0x00, 0x06]);
        assert_eq!(spawn[ltgr + 14..ltgr + 16], BR);
        // lg %r1, 160(%r15); ...; basr %r14, %r1; ...; svc 1
        assert_eq!(spawn[ltgr + 16..ltgr + 22], [0xe3, 0x10, 0xf0, 0xa0, 0x00, 0x04]);
        assert_eq!(spawn[ltgr + 28..ltgr + 30], [0x0d, 0xe1]);
        assert!(spawn.ends_with(&[0x0a, 0x01, 0, 0]));
        assert!(helper("__ryvex_thread_other").is_none());
    }
}
