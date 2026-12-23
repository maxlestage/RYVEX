//! Memory that goes away: the function `protect` of the random programs,
//! which takes a page away or gives it back, so that a load that the
//! optimizer or a backend moves above the condition that says whether the
//! memory is still there stops the program.
//!
//! `ptr protect(ptr p, i32 how)` gives the [`PAGE`] bytes at `p` (aligned to
//! as many) the rights `how` (0: none, 3: to read and write) and returns
//! `p`: a pointer nothing knows the object of. A program of
//! [`crate::program`] defines it as a function that only returns `p`, so
//! that its module is whole by itself (the C programs of [`crate::cprog`]
//! do too, unless [`DEFINE`] is defined). What runs the programs here takes
//! that definition out before anything is optimized, then gives its own:
//! for the interpreter, a call of its `mprotect` ([`interpreted`]); for a
//! Linux executable, the system call in the machine code of the target
//! ([`machine_code`]); for WebAssembly, whose memory has no rights, a
//! function of the host that returns `p`.

use ryvex_codegen::{Arch, CompiledFunction};
use ryvex_ir::{Builder, ByteOrder, Function, Inline, Inst, Linkage, Module, Type};
use std::borrow::Cow;

/// The name of the function.
pub const PROTECT: &str = "protect";
/// The bytes it takes or gives back: at least a page of every Linux.
pub const PAGE: u32 = 65536;
/// The macro that makes the C programs declare `protect` and not define it.
pub const DEFINE: &str = "RYVEX_FUZZ_PROTECT";

/// `protect` for a module that must be whole by itself: it does nothing.
pub fn stand_in() -> Function {
    let mut f = Function::new(PROTECT, vec![Type::Ptr, Type::I32], Some(Type::Ptr));
    f.linkage = Linkage::Local;
    f.inline = Inline::Never;
    let mut b = Builder::new(&mut f);
    let p = b.params()[0];
    b.ret(Some(p));
    f
}

/// Whether the module calls `protect` and does not define it.
pub fn wants(m: &Module) -> bool {
    !m.defines(PROTECT)
        && m.functions
            .iter()
            .any(|f| f.insts.iter().any(|d| matches!(&d.inst, Inst::Call(name, ..) if name.as_str() == PROTECT)))
}

/// The module without its definition of `protect`: a call of it may then do
/// anything, for the optimizer. The data objects that are whole pages of
/// zeros are aligned as pages.
pub fn opened(m: &Module) -> Cow<'_, Module> {
    if !m.defines(PROTECT) {
        return Cow::Borrowed(m);
    }
    let mut m = m.clone();
    m.functions.retain(|f| f.name != PROTECT);
    for d in &mut m.data {
        if d.bytes.is_empty() && d.zeros > 0 && d.zeros.is_multiple_of(PAGE as u64) {
            d.align = PAGE;
        }
    }
    Cow::Owned(m)
}

/// The module with a `protect` that calls the `mprotect` of the interpreter.
pub fn interpreted(m: &Module) -> Cow<'_, Module> {
    let mut m = opened(m);
    if wants(&m) {
        let mut f = Function::new(PROTECT, vec![Type::Ptr, Type::I32], Some(Type::Ptr));
        let mut b = Builder::new(&mut f);
        let (p, how) = (b.params()[0], b.params()[1]);
        let len = b.iconst(Type::I64, PAGE as i64);
        b.call("mprotect", vec![p, len, how], Some(Type::I32));
        b.ret(Some(p));
        m.to_mut().functions.push(f);
    }
    m
}

/// `protect` in the machine code of a Linux target: the system call
/// `mprotect(p, 65536, how & 3)`, then `p` in the register of the result.
/// `None` for the architectures that are not Linux targets.
pub fn machine_code(arch: Arch) -> Option<CompiledFunction> {
    let words = |order: ByteOrder, words: &[u32]| -> Vec<u8> {
        let bytes = |w: &u32| if order == ByteOrder::Big { w.to_be_bytes() } else { w.to_le_bytes() };
        words.iter().flat_map(bytes).collect()
    };
    let code = match arch {
        // mov edx, esi; mov esi, 65536; mov eax, 10; syscall; mov rax, rdi; ret
        Arch::X86_64 => vec![
            0x89, 0xf2, 0xbe, 0, 0, 1, 0, 0xb8, 10, 0, 0, 0, 0x0f, 0x05, 0x48, 0x89, 0xf8, 0xc3, //
        ],
        // push ebx; mov ebx, [esp + 8]; mov edx, [esp + 12]; mov ecx, 65536;
        // mov eax, 125; int 0x80; mov eax, ebx; pop ebx; ret
        Arch::I686 => vec![
            0x53, 0x8b, 0x5c, 0x24, 8, 0x8b, 0x54, 0x24, 12, 0xb9, 0, 0, 1, 0, 0xb8, 125, 0, 0, 0, 0xcd, 0x80, 0x89,
            0xd8, 0x5b, 0xc3,
        ],
        // mov x3, x0; and w2, w1, #3; mov x1, #65536; mov x8, #226; svc #0;
        // mov x0, x3; ret
        Arch::Aarch64 => words(
            ByteOrder::Little,
            &[0xaa00_03e3, 0x1200_0422, 0xd2a0_0021, 0xd280_1c48, 0xd400_0001, 0xaa03_03e0, 0xd65f_03c0],
        ),
        // push {r7}; mov r3, r0; and r2, r1, #3; mov r1, #65536; mov r7, #125;
        // svc #0; mov r0, r3; pop {r7}; bx lr
        Arch::Armv7 => words(
            ByteOrder::Little,
            &[
                0xe52d_7004,
                0xe1a0_3000,
                0xe201_2003,
                0xe3a0_1801,
                0xe3a0_707d,
                0xef00_0000,
                0xe1a0_0003,
                0xe49d_7004,
                0xe12f_ff1e,
            ],
        ),
        // mv a3, a0; andi a2, a1, 3; lui a1, 16; li a7, 226; ecall;
        // mv a0, a3; ret
        Arch::Riscv64 | Arch::Riscv32 => words(
            ByteOrder::Little,
            &[0x0005_0693, 0x0035_f613, 0x0001_05b7, 0x0e20_0893, 0x0000_0073, 0x0006_8513, 0x0000_8067],
        ),
        // move $a3, $a0; andi $a2, $a1, 3; lu12i.w $a1, 16; ori $a7, $zero, 226;
        // syscall 0; move $a0, $a3; ret
        Arch::Loongarch64 => words(
            ByteOrder::Little,
            &[0x0015_0087, 0x0340_0ca6, 0x1400_0205, 0x0383_880b, 0x002b_0000, 0x0015_00e4, 0x4c00_0020],
        ),
        // std r3, -16(r1); clrldi r5, r4, 62; lis r4, 1; li r0, 125; sc;
        // ld r3, -16(r1); blr
        Arch::Ppc64le | Arch::Ppc64 => words(
            arch.byte_order(),
            &[0xf861_fff0, 0x7885_07a0, 0x3c80_0001, 0x3800_007d, 0x4400_0002, 0xe861_fff0, 0x4e80_0020],
        ),
        // andi $a2, $a1, 3; lui $a1, 1; li $v0, 5010; syscall; move $v0, $a0;
        // jr $ra; nop
        Arch::Mips64el | Arch::Mips64 => {
            words(arch.byte_order(), &[0x30a6_0003, 0x3c05_0001, 0x2402_1392, 0x0000_000c, 0x0080_1025, 0x03e0_0008, 0])
        }
        // lgr %r5, %r2; llgfr %r4, %r3; llilh %r3, 1; svc 125; lgr %r2, %r5;
        // br %r14
        Arch::S390x => words(ByteOrder::Big, &[0xb904_0052, 0xb916_0043, 0xa53e_0001, 0x0a7d_b904, 0x0025_07fe]),
        // mov %o0, %o4; and %o1, 3, %o2; sethi %hi(65536), %o1; mov 74, %g1;
        // ta 0x6d; retl; mov %o4, %o0
        Arch::Sparc64 => words(
            ByteOrder::Big,
            &[0x9810_0008, 0x940a_6003, 0x1300_0040, 0x8210_204a, 0x91d0_206d, 0x81c3_e008, 0x9010_000c],
        ),
        _ => return None,
    };
    Some(CompiledFunction {
        name: PROTECT.into(),
        linkage: Linkage::Export,
        code,
        relocs: vec![],
        align: 16,
        thumb: false,
    })
}
