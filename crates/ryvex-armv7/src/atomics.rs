//! The atomic operations of [`ryvex_codegen::threads`] in the machine code of
//! ARMv7-A: the address in r0, the first operand in r2 and r3, the second
//! on the stack, as the AAPCS has them; the result in r0 and r1 and, of
//! `cas`, whether it wrote in r2.
//!
//! The operations that read and write are loops of `ldrex` and `strex`
//! (`ldrexb`, `ldrexh`, `ldrexd`), each between two barriers (`dmb ish`),
//! as clang writes them for the order of sequential consistency; a load
//! has the barrier after it. They are written in A32, which a module of
//! Thumb code calls through the `blx` of the linker
//! ([`ryvex_codegen::thumb`]).

use ryvex_codegen::{CompiledFunction, threads};
use ryvex_ir::{Linkage, Module};

/// The code of the operation `op` on `size` bytes (0 for the fence), if
/// there is one.
#[rustfmt::skip]
fn code(op: &str, size: u32) -> Option<&'static [u32]> {
    Some(match (op, size) {
        ("load", 1) => &[
            0xe5d0_0000, // ldrb r0, [r0]
            0xf57f_f05b, // dmb ish
            0xe3a0_1000, // mov r1, #0
            0xe12f_ff1e, // bx lr
        ],
        ("store", 1) => &[
            0xf57f_f05b, // dmb ish
            0xe5c0_2000, // strb r2, [r0]
            0xf57f_f05b, // dmb ish
            0xe12f_ff1e, // bx lr
        ],
        ("swap", 1) => &[
            0xf57f_f05b, // dmb ish
            0xe1d0_3f9f, // ldrexb r3, [r0]
            0xe1c0_1f92, // strexb r1, r2, [r0]
            0xe351_0000, // cmp r1, #0
            0x1aff_fffb, // bne -12
            0xf57f_f05b, // dmb ish
            0xe1a0_0003, // mov r0, r3
            0xe3a0_1000, // mov r1, #0
            0xe12f_ff1e, // bx lr
        ],
        ("add", 1) => &[
            0xf57f_f05b, // dmb ish
            0xe1d0_3f9f, // ldrexb r3, [r0]
            0xe083_c002, // add r12, r3, r2
            0xe1c0_1f9c, // strexb r1, r12, [r0]
            0xe351_0000, // cmp r1, #0
            0x1aff_fffa, // bne -16
            0xf57f_f05b, // dmb ish
            0xe1a0_0003, // mov r0, r3
            0xe3a0_1000, // mov r1, #0
            0xe12f_ff1e, // bx lr
        ],
        ("cas", 1) => &[
            0xe6ef_2072, // uxtb r2, r2
            0xe59d_c000, // ldr r12, [sp]
            0xf57f_f05b, // dmb ish
            0xe1d0_3f9f, // ldrexb r3, [r0]
            0xe153_0002, // cmp r3, r2
            0x1a00_0002, // bne +16
            0xe1c0_1f9c, // strexb r1, r12, [r0]
            0xe351_0000, // cmp r1, #0
            0x1aff_fff9, // bne -20
            0xf57f_f01f, // clrex
            0xf57f_f05b, // dmb ish
            0xe1a0_0003, // mov r0, r3
            0xe3a0_1000, // mov r1, #0
            0x03a0_2001, // moveq r2, #1
            0x13a0_2000, // movne r2, #0
            0xe12f_ff1e, // bx lr
        ],
        ("load", 2) => &[
            0xe1d0_00b0, // ldrh r0, [r0]
            0xf57f_f05b, // dmb ish
            0xe3a0_1000, // mov r1, #0
            0xe12f_ff1e, // bx lr
        ],
        ("store", 2) => &[
            0xf57f_f05b, // dmb ish
            0xe1c0_20b0, // strh r2, [r0]
            0xf57f_f05b, // dmb ish
            0xe12f_ff1e, // bx lr
        ],
        ("swap", 2) => &[
            0xf57f_f05b, // dmb ish
            0xe1f0_3f9f, // ldrexh r3, [r0]
            0xe1e0_1f92, // strexh r1, r2, [r0]
            0xe351_0000, // cmp r1, #0
            0x1aff_fffb, // bne -12
            0xf57f_f05b, // dmb ish
            0xe1a0_0003, // mov r0, r3
            0xe3a0_1000, // mov r1, #0
            0xe12f_ff1e, // bx lr
        ],
        ("add", 2) => &[
            0xf57f_f05b, // dmb ish
            0xe1f0_3f9f, // ldrexh r3, [r0]
            0xe083_c002, // add r12, r3, r2
            0xe1e0_1f9c, // strexh r1, r12, [r0]
            0xe351_0000, // cmp r1, #0
            0x1aff_fffa, // bne -16
            0xf57f_f05b, // dmb ish
            0xe1a0_0003, // mov r0, r3
            0xe3a0_1000, // mov r1, #0
            0xe12f_ff1e, // bx lr
        ],
        ("cas", 2) => &[
            0xe6ff_2072, // uxth r2, r2
            0xe59d_c000, // ldr r12, [sp]
            0xf57f_f05b, // dmb ish
            0xe1f0_3f9f, // ldrexh r3, [r0]
            0xe153_0002, // cmp r3, r2
            0x1a00_0002, // bne +16
            0xe1e0_1f9c, // strexh r1, r12, [r0]
            0xe351_0000, // cmp r1, #0
            0x1aff_fff9, // bne -20
            0xf57f_f01f, // clrex
            0xf57f_f05b, // dmb ish
            0xe1a0_0003, // mov r0, r3
            0xe3a0_1000, // mov r1, #0
            0x03a0_2001, // moveq r2, #1
            0x13a0_2000, // movne r2, #0
            0xe12f_ff1e, // bx lr
        ],
        ("load", 4) => &[
            0xe590_0000, // ldr r0, [r0]
            0xf57f_f05b, // dmb ish
            0xe3a0_1000, // mov r1, #0
            0xe12f_ff1e, // bx lr
        ],
        ("store", 4) => &[
            0xf57f_f05b, // dmb ish
            0xe580_2000, // str r2, [r0]
            0xf57f_f05b, // dmb ish
            0xe12f_ff1e, // bx lr
        ],
        ("swap", 4) => &[
            0xf57f_f05b, // dmb ish
            0xe190_3f9f, // ldrex r3, [r0]
            0xe180_1f92, // strex r1, r2, [r0]
            0xe351_0000, // cmp r1, #0
            0x1aff_fffb, // bne -12
            0xf57f_f05b, // dmb ish
            0xe1a0_0003, // mov r0, r3
            0xe3a0_1000, // mov r1, #0
            0xe12f_ff1e, // bx lr
        ],
        ("add", 4) => &[
            0xf57f_f05b, // dmb ish
            0xe190_3f9f, // ldrex r3, [r0]
            0xe083_c002, // add r12, r3, r2
            0xe180_1f9c, // strex r1, r12, [r0]
            0xe351_0000, // cmp r1, #0
            0x1aff_fffa, // bne -16
            0xf57f_f05b, // dmb ish
            0xe1a0_0003, // mov r0, r3
            0xe3a0_1000, // mov r1, #0
            0xe12f_ff1e, // bx lr
        ],
        ("cas", 4) => &[
            0xe59d_c000, // ldr r12, [sp]
            0xf57f_f05b, // dmb ish
            0xe190_3f9f, // ldrex r3, [r0]
            0xe153_0002, // cmp r3, r2
            0x1a00_0002, // bne +16
            0xe180_1f9c, // strex r1, r12, [r0]
            0xe351_0000, // cmp r1, #0
            0x1aff_fff9, // bne -20
            0xf57f_f01f, // clrex
            0xf57f_f05b, // dmb ish
            0xe1a0_0003, // mov r0, r3
            0xe3a0_1000, // mov r1, #0
            0x03a0_2001, // moveq r2, #1
            0x13a0_2000, // movne r2, #0
            0xe12f_ff1e, // bx lr
        ],
        ("load", 8) => &[
            0xe1b0_2f9f, // ldrexd r2, r3, [r0]
            0xf57f_f01f, // clrex
            0xf57f_f05b, // dmb ish
            0xe1a0_0002, // mov r0, r2
            0xe1a0_1003, // mov r1, r3
            0xe12f_ff1e, // bx lr
        ],
        ("store", 8) | ("swap", 8) => &[
            0xe92d_0030, // push {r4, r5}
            0xf57f_f05b, // dmb ish
            0xe1b0_4f9f, // ldrexd r4, r5, [r0]
            0xe1a0_1f92, // strexd r1, r2, r3, [r0]
            0xe351_0000, // cmp r1, #0
            0x1aff_fffb, // bne -12
            0xf57f_f05b, // dmb ish
            0xe1a0_0004, // mov r0, r4
            0xe1a0_1005, // mov r1, r5
            0xe8bd_0030, // pop {r4, r5}
            0xe12f_ff1e, // bx lr
        ],
        ("add", 8) => &[
            0xe92d_00f0, // push {r4, r5, r6, r7}
            0xf57f_f05b, // dmb ish
            0xe1b0_4f9f, // ldrexd r4, r5, [r0]
            0xe094_6002, // adds r6, r4, r2
            0xe0a5_7003, // adc r7, r5, r3
            0xe1a0_1f96, // strexd r1, r6, r7, [r0]
            0xe351_0000, // cmp r1, #0
            0x1aff_fff9, // bne -20
            0xf57f_f05b, // dmb ish
            0xe1a0_0004, // mov r0, r4
            0xe1a0_1005, // mov r1, r5
            0xe8bd_00f0, // pop {r4, r5, r6, r7}
            0xe12f_ff1e, // bx lr
        ],
        ("cas", 8) => &[
            0xe92d_00f0, // push {r4, r5, r6, r7}
            0xe1cd_61d0, // ldrd r6, r7, [sp, #16]
            0xf57f_f05b, // dmb ish
            0xe1b0_4f9f, // ldrexd r4, r5, [r0]
            0xe154_0002, // cmp r4, r2
            0x0155_0003, // cmpeq r5, r3
            0x1a00_0002, // bne +16
            0xe1a0_1f96, // strexd r1, r6, r7, [r0]
            0xe351_0000, // cmp r1, #0
            0x1aff_fff8, // bne -24
            0xf57f_f01f, // clrex
            0xf57f_f05b, // dmb ish
            0xe1a0_0004, // mov r0, r4
            0xe1a0_1005, // mov r1, r5
            0x03a0_2001, // moveq r2, #1
            0x13a0_2000, // movne r2, #0
            0xe8bd_00f0, // pop {r4, r5, r6, r7}
            0xe12f_ff1e, // bx lr
        ],
        ("fence", 0) => &[
            0xf57f_f05b, // dmb ish
            0xe12f_ff1e, // bx lr
        ],
        _ => return None,
    })
}

/// The function `name` of [`ryvex_codegen::threads`], if it is an atomic
/// operation the target has.
pub fn atomic(name: &str) -> Option<CompiledFunction> {
    let (op, size) = threads::atomic_of_name(name)?;
    let code = code(op, size)?;
    Some(CompiledFunction {
        name: name.into(),
        linkage: Linkage::Local,
        code: code.iter().flat_map(|w| w.to_le_bytes()).collect(),
        relocs: vec![],
        align: 4,
        thumb: false,
    })
}

/// The atomic operations `module` calls ([`threads::atomics`]), which its
/// object gets.
pub fn atomics(module: &Module) -> Vec<CompiledFunction> {
    threads::atomics(module).iter().filter_map(|name| atomic(name)).collect()
}
