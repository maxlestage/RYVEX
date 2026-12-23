//! The atomic operations of [`ryvex_codegen::threads`] in the machine code of
//! RISC-V 32: the address in a0, the first operand in a1 and a2, the
//! second in a3 and a4, as ILP32D has them; the result in a0 and a1 and, of
//! `cas`, whether it wrote in a2.
//!
//! They use the A extension, as those of RISC-V 64: `amoswap` and `amoadd`
//! on 4 bytes, `lr` / `sc` loops for the others; on 1 and 2 bytes the loop
//! works on the aligned word that holds them. The extension has nothing on
//! 8 bytes here: [`ryvex_codegen::threads::atomic_bytes`] says so to the
//! front-ends.

use ryvex_codegen::{CompiledFunction, threads};
use ryvex_ir::{Linkage, Module};

/// The code of the operation `op` on `size` bytes (0 for the fence), if
/// there is one.
#[rustfmt::skip]
fn code(op: &str, size: u32) -> Option<&'static [u32]> {
    Some(match (op, size) {
        ("load", 1) => &[
            0x0330_000f, // fence rw, rw
            0x0005_4503, // lbu a0, 0(a0)
            0x0230_000f, // fence r, rw
            0x0000_0593, // addi a1, zero, 0
            0x0000_8067, // jalr zero, 0(ra)
        ],
        ("store", 1) => &[
            0x0310_000f, // fence rw, w
            0x00b5_0023, // sb a1, 0(a0)
            0x0330_000f, // fence rw, rw
            0x0000_8067, // jalr zero, 0(ra)
        ],
        ("swap", 1) => &[
            0x0035_7293, // andi t0, a0, 3
            0xffc5_7513, // andi a0, a0, -4
            0x0032_9293, // slli t0, t0, 3
            0x0ff0_0313, // addi t1, zero, 255
            0x0053_1333, // sll t1, t1, t0
            0xfff3_4e93, // xori t4, t1, -1
            0x0055_95b3, // sll a1, a1, t0
            0x0065_f5b3, // and a1, a1, t1
            0x1605_23af, // lr.w.aqrl t2, (a0)
            0x01d3_fe33, // and t3, t2, t4
            0x00be_6e33, // or t3, t3, a1
            0x1bc5_2f2f, // sc.w.rl t5, t3, (a0)
            0xfe0f_18e3, // bne t5, zero, -16
            0x0063_f3b3, // and t2, t2, t1
            0x0053_d533, // srl a0, t2, t0
            0x0000_0593, // addi a1, zero, 0
            0x0000_8067, // jalr zero, 0(ra)
        ],
        ("add", 1) => &[
            0x0035_7293, // andi t0, a0, 3
            0xffc5_7513, // andi a0, a0, -4
            0x0032_9293, // slli t0, t0, 3
            0x0ff0_0313, // addi t1, zero, 255
            0x0053_1333, // sll t1, t1, t0
            0xfff3_4e93, // xori t4, t1, -1
            0x0055_95b3, // sll a1, a1, t0
            0x0065_f5b3, // and a1, a1, t1
            0x1605_23af, // lr.w.aqrl t2, (a0)
            0x00b3_8e33, // add t3, t2, a1
            0x006e_7e33, // and t3, t3, t1
            0x01d3_ffb3, // and t6, t2, t4
            0x01fe_6e33, // or t3, t3, t6
            0x1bc5_2f2f, // sc.w.rl t5, t3, (a0)
            0xfe0f_14e3, // bne t5, zero, -24
            0x0063_f3b3, // and t2, t2, t1
            0x0053_d533, // srl a0, t2, t0
            0x0000_0593, // addi a1, zero, 0
            0x0000_8067, // jalr zero, 0(ra)
        ],
        ("cas", 1) => &[
            0x0035_7293, // andi t0, a0, 3
            0xffc5_7513, // andi a0, a0, -4
            0x0032_9293, // slli t0, t0, 3
            0x0ff0_0313, // addi t1, zero, 255
            0x0053_1333, // sll t1, t1, t0
            0xfff3_4e93, // xori t4, t1, -1
            0x0055_95b3, // sll a1, a1, t0
            0x0065_f5b3, // and a1, a1, t1
            0x0056_96b3, // sll a3, a3, t0
            0x0066_f6b3, // and a3, a3, t1
            0x1605_23af, // lr.w.aqrl t2, (a0)
            0x0063_fe33, // and t3, t2, t1
            0x00be_1e63, // bne t3, a1, +28
            0x01d3_ffb3, // and t6, t2, t4
            0x00df_efb3, // or t6, t6, a3
            0x1bf5_2f2f, // sc.w.rl t5, t6, (a0)
            0xfe0f_14e3, // bne t5, zero, -24
            0x0010_0613, // addi a2, zero, 1
            0x0080_006f, // j +8
            0x0000_0613, // addi a2, zero, 0
            0x005e_5533, // srl a0, t3, t0
            0x0000_0593, // addi a1, zero, 0
            0x0000_8067, // jalr zero, 0(ra)
        ],
        ("load", 2) => &[
            0x0330_000f, // fence rw, rw
            0x0005_5503, // lhu a0, 0(a0)
            0x0230_000f, // fence r, rw
            0x0000_0593, // addi a1, zero, 0
            0x0000_8067, // jalr zero, 0(ra)
        ],
        ("store", 2) => &[
            0x0310_000f, // fence rw, w
            0x00b5_1023, // sh a1, 0(a0)
            0x0330_000f, // fence rw, rw
            0x0000_8067, // jalr zero, 0(ra)
        ],
        ("swap", 2) => &[
            0x0035_7293, // andi t0, a0, 3
            0xffc5_7513, // andi a0, a0, -4
            0x0032_9293, // slli t0, t0, 3
            0x0001_0337, // lui t1, 16
            0xfff3_0313, // addi t1, t1, -1
            0x0053_1333, // sll t1, t1, t0
            0xfff3_4e93, // xori t4, t1, -1
            0x0055_95b3, // sll a1, a1, t0
            0x0065_f5b3, // and a1, a1, t1
            0x1605_23af, // lr.w.aqrl t2, (a0)
            0x01d3_fe33, // and t3, t2, t4
            0x00be_6e33, // or t3, t3, a1
            0x1bc5_2f2f, // sc.w.rl t5, t3, (a0)
            0xfe0f_18e3, // bne t5, zero, -16
            0x0063_f3b3, // and t2, t2, t1
            0x0053_d533, // srl a0, t2, t0
            0x0000_0593, // addi a1, zero, 0
            0x0000_8067, // jalr zero, 0(ra)
        ],
        ("add", 2) => &[
            0x0035_7293, // andi t0, a0, 3
            0xffc5_7513, // andi a0, a0, -4
            0x0032_9293, // slli t0, t0, 3
            0x0001_0337, // lui t1, 16
            0xfff3_0313, // addi t1, t1, -1
            0x0053_1333, // sll t1, t1, t0
            0xfff3_4e93, // xori t4, t1, -1
            0x0055_95b3, // sll a1, a1, t0
            0x0065_f5b3, // and a1, a1, t1
            0x1605_23af, // lr.w.aqrl t2, (a0)
            0x00b3_8e33, // add t3, t2, a1
            0x006e_7e33, // and t3, t3, t1
            0x01d3_ffb3, // and t6, t2, t4
            0x01fe_6e33, // or t3, t3, t6
            0x1bc5_2f2f, // sc.w.rl t5, t3, (a0)
            0xfe0f_14e3, // bne t5, zero, -24
            0x0063_f3b3, // and t2, t2, t1
            0x0053_d533, // srl a0, t2, t0
            0x0000_0593, // addi a1, zero, 0
            0x0000_8067, // jalr zero, 0(ra)
        ],
        ("cas", 2) => &[
            0x0035_7293, // andi t0, a0, 3
            0xffc5_7513, // andi a0, a0, -4
            0x0032_9293, // slli t0, t0, 3
            0x0001_0337, // lui t1, 16
            0xfff3_0313, // addi t1, t1, -1
            0x0053_1333, // sll t1, t1, t0
            0xfff3_4e93, // xori t4, t1, -1
            0x0055_95b3, // sll a1, a1, t0
            0x0065_f5b3, // and a1, a1, t1
            0x0056_96b3, // sll a3, a3, t0
            0x0066_f6b3, // and a3, a3, t1
            0x1605_23af, // lr.w.aqrl t2, (a0)
            0x0063_fe33, // and t3, t2, t1
            0x00be_1e63, // bne t3, a1, +28
            0x01d3_ffb3, // and t6, t2, t4
            0x00df_efb3, // or t6, t6, a3
            0x1bf5_2f2f, // sc.w.rl t5, t6, (a0)
            0xfe0f_14e3, // bne t5, zero, -24
            0x0010_0613, // addi a2, zero, 1
            0x0080_006f, // j +8
            0x0000_0613, // addi a2, zero, 0
            0x005e_5533, // srl a0, t3, t0
            0x0000_0593, // addi a1, zero, 0
            0x0000_8067, // jalr zero, 0(ra)
        ],
        ("load", 4) => &[
            0x0330_000f, // fence rw, rw
            0x0005_2503, // lw a0, 0(a0)
            0x0230_000f, // fence r, rw
            0x0000_0593, // addi a1, zero, 0
            0x0000_8067, // jalr zero, 0(ra)
        ],
        ("store", 4) => &[
            0x0310_000f, // fence rw, w
            0x00b5_2023, // sw a1, 0(a0)
            0x0330_000f, // fence rw, rw
            0x0000_8067, // jalr zero, 0(ra)
        ],
        ("swap", 4) => &[
            0x0eb5_252f, // amoswap.w.aqrl a0, a1, (a0)
            0x0000_0593, // addi a1, zero, 0
            0x0000_8067, // jalr zero, 0(ra)
        ],
        ("add", 4) => &[
            0x06b5_252f, // amoadd.w.aqrl a0, a1, (a0)
            0x0000_0593, // addi a1, zero, 0
            0x0000_8067, // jalr zero, 0(ra)
        ],
        ("cas", 4) => &[
            0x1605_22af, // lr.w.aqrl t0, (a0)
            0x00b2_9a63, // bne t0, a1, +20
            0x1ad5_232f, // sc.w.rl t1, a3, (a0)
            0xfe03_1ae3, // bne t1, zero, -12
            0x0010_0613, // addi a2, zero, 1
            0x0080_006f, // j +8
            0x0000_0613, // addi a2, zero, 0
            0x0002_8513, // addi a0, t0, 0
            0x0000_0593, // addi a1, zero, 0
            0x0000_8067, // jalr zero, 0(ra)
        ],
        ("fence", 0) => &[
            0x0330_000f, // fence rw, rw
            0x0000_8067, // jalr zero, 0(ra)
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
