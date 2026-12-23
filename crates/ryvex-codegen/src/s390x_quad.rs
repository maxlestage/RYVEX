//! The `long double` of s390x Linux, the binary128 of IEEE 754, which the
//! IR has no value for: the C front-end holds one in two integers (its two
//! doublewords) and computes with the small functions here, written in
//! machine code, which the s390x backend adds to the object of a module
//! that calls them ([`functions`]), local to it.
//!
//! libgcc has no function for the arithmetic of that type on s390x (no
//! `__addtf3`...): the processor computes it, and GCC and clang use its
//! instructions of the extended format (`axbr`, `cxbr`, `lxdbr`,
//! `cfxbr`...), on a pair of float registers (%f0 and %f2 hold the high
//! and the low doublewords of one, %f4 and %f6 another). The functions do
//! the same, in the rounding mode of the system (to nearest) but for the
//! conversions to integers, which truncate, as C has it. The conversions
//! between unsigned integers and the type are those of a z196, which the
//! backend targets.
//!
//! A `long double` is in memory, by its address: the arithmetic writes its
//! result at the address given first (`out`), the comparison gives a
//! number, a conversion from a scalar takes it in its register (%r3 or
//! %f0) and writes the result at `out`, a conversion to a scalar gives it
//! in %r2 or %f0, as the convention of the ELF ABI has them. They write
//! only %r2 and %f0 to %f6, which a call may overwrite.

use crate::CompiledFunction;
use ryvex_ir::{Inst, Linkage, Module};

/// What the functions do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    /// `(out, a, b)`: `*out = *a + *b`.
    Add,
    Sub,
    Mul,
    Div,
    /// `(a, b) -> i32`: 0 when equal, 1 when `*a < *b`, 2 when greater, 3
    /// when unordered (a NaN), the condition code of `cxbr`.
    Cmp,
    /// `(out, x)`: the `float` `x` as a `long double`.
    FromF32,
    FromF64,
    /// `(out, x)`: the `int` `x`.
    FromI32,
    /// `(out, x)`: the `unsigned` `x`.
    FromU32,
    /// `(out, x)`: the `long` `x`.
    FromI64,
    /// `(out, x)`: the `unsigned long` `x`.
    FromU64,
    /// `(a) -> f32`: `*a` rounded to a `float`.
    ToF32,
    ToF64,
    /// `(a) -> i32`: `*a` truncated to an `int`, extended to 64 bits.
    ToI32,
    /// `(a) -> i32`: truncated to an `unsigned`, extended to 64 bits.
    ToU32,
    /// `(a) -> i64`: truncated to a `long`.
    ToI64,
    /// `(a) -> i64`: truncated to an `unsigned long`.
    ToU64,
}

impl Op {
    pub const ALL: [Op; 17] = [
        Op::Add,
        Op::Sub,
        Op::Mul,
        Op::Div,
        Op::Cmp,
        Op::FromF32,
        Op::FromF64,
        Op::FromI32,
        Op::FromU32,
        Op::FromI64,
        Op::FromU64,
        Op::ToF32,
        Op::ToF64,
        Op::ToI32,
        Op::ToU32,
        Op::ToI64,
        Op::ToU64,
    ];

    /// The name of its function.
    pub fn name(self) -> &'static str {
        match self {
            Op::Add => "__ryvex_s390x_quad_add",
            Op::Sub => "__ryvex_s390x_quad_sub",
            Op::Mul => "__ryvex_s390x_quad_mul",
            Op::Div => "__ryvex_s390x_quad_div",
            Op::Cmp => "__ryvex_s390x_quad_cmp",
            Op::FromF32 => "__ryvex_s390x_quad_from_f32",
            Op::FromF64 => "__ryvex_s390x_quad_from_f64",
            Op::FromI32 => "__ryvex_s390x_quad_from_i32",
            Op::FromU32 => "__ryvex_s390x_quad_from_u32",
            Op::FromI64 => "__ryvex_s390x_quad_from_i64",
            Op::FromU64 => "__ryvex_s390x_quad_from_u64",
            Op::ToF32 => "__ryvex_s390x_quad_to_f32",
            Op::ToF64 => "__ryvex_s390x_quad_to_f64",
            Op::ToI32 => "__ryvex_s390x_quad_to_i32",
            Op::ToU32 => "__ryvex_s390x_quad_to_u32",
            Op::ToI64 => "__ryvex_s390x_quad_to_i64",
            Op::ToU64 => "__ryvex_s390x_quad_to_u64",
        }
    }

    pub fn of_name(name: &str) -> Option<Op> {
        Op::ALL.into_iter().find(|op| op.name() == name)
    }

    /// The function that does what a function of libgcc does on the other
    /// targets (`__addtf3`, `__extenddftf2`, `__fixtfsi`...), but the
    /// comparisons, which are [`Op::Cmp`].
    pub fn of_libgcc(name: &str) -> Option<Op> {
        Some(match name {
            "__addtf3" => Op::Add,
            "__subtf3" => Op::Sub,
            "__multf3" => Op::Mul,
            "__divtf3" => Op::Div,
            "__extendsftf2" => Op::FromF32,
            "__extenddftf2" => Op::FromF64,
            "__floatsitf" => Op::FromI32,
            "__floatunsitf" => Op::FromU32,
            "__floatditf" => Op::FromI64,
            "__floatunditf" => Op::FromU64,
            "__trunctfsf2" => Op::ToF32,
            "__trunctfdf2" => Op::ToF64,
            "__fixtfsi" => Op::ToI32,
            "__fixunstfsi" => Op::ToU32,
            "__fixtfdi" => Op::ToI64,
            "__fixunstfdi" => Op::ToU64,
            _ => return None,
        })
    }
}

const R2: u8 = 2;
const R3: u8 = 3;
const R4: u8 = 4;
/// `br %r14`.
const RETURN: [u8; 2] = [0x07, 0xfe];

/// An instruction of the format RRE, or RRF-e with its masks (`m3`).
fn rre(op: u16, m3: u8, r1: u8, r2: u8) -> [u8; 4] {
    let [a, b] = op.to_be_bytes();
    [a, b, m3 << 4, r1 << 4 | r2]
}

/// Loads the `long double` at the address in `base` into the pair of
/// float registers from `f` (`ld f, 0(base)`; `ld f+2, 8(base)`).
fn load(c: &mut Vec<u8>, f: u8, base: u8) {
    c.extend([0x68, f << 4, base << 4, 0x00]);
    c.extend([0x68, (f + 2) << 4, base << 4, 0x08]);
}

/// Stores the pair %f0 and %f2 at the address in %r2 (`std`).
fn store_out(c: &mut Vec<u8>) {
    c.extend([0x60, 0x00, R2 << 4, 0x00]);
    c.extend([0x60, 0x20, R2 << 4, 0x08]);
}

/// The rounding of a conversion to an integer: toward zero.
const TRUNCATE: u8 = 5;

/// The machine code of a function.
pub fn code(op: Op) -> Vec<u8> {
    let mut c = vec![];
    match op {
        Op::Add | Op::Sub | Op::Mul | Op::Div => {
            load(&mut c, 0, R3);
            load(&mut c, 4, R4);
            // axbr, sxbr, mxbr, dxbr %f0, %f4
            let opcode = match op {
                Op::Add => 0xb34a,
                Op::Sub => 0xb34b,
                Op::Mul => 0xb34c,
                _ => 0xb34d,
            };
            c.extend(rre(opcode, 0, 0, 4));
            store_out(&mut c);
        }
        Op::Cmp => {
            load(&mut c, 0, R2);
            load(&mut c, 4, R3);
            c.extend(rre(0xb349, 0, 0, 4)); // cxbr %f0, %f4
            c.extend([0xa7, R2 << 4 | 0x9, 0, 0]); // lghi %r2, 0
            c.extend(rre(0xb222, 0, R2, 0)); // ipm %r2: the code in bits 2 and 3
            c.extend([0x88, R2 << 4, 0x00, 28]); // srl %r2, 28
        }
        Op::FromF32 | Op::FromF64 | Op::FromI32 | Op::FromU32 | Op::FromI64 | Op::FromU64 => {
            c.extend(match op {
                Op::FromF32 => rre(0xb306, 0, 0, 0),  // lxebr %f0, %f0
                Op::FromF64 => rre(0xb305, 0, 0, 0),  // lxdbr %f0, %f0
                Op::FromI32 => rre(0xb396, 0, 0, R3), // cxfbr %f0, %r3
                Op::FromU32 => rre(0xb392, 0, 0, R3), // cxlfbr %f0, 0, %r3, 0
                Op::FromI64 => rre(0xb3a6, 0, 0, R3), // cxgbr %f0, %r3
                _ => rre(0xb3a2, 0, 0, R3),           // cxlgbr %f0, 0, %r3, 0
            });
            store_out(&mut c);
        }
        Op::ToF32 | Op::ToF64 | Op::ToI32 | Op::ToU32 | Op::ToI64 | Op::ToU64 => {
            load(&mut c, 0, R2);
            c.extend(match op {
                Op::ToF32 => rre(0xb346, 0, 0, 0),         // lexbr %f0, %f0
                Op::ToF64 => rre(0xb345, 0, 0, 0),         // ldxbr %f0, %f0
                Op::ToI32 => rre(0xb39a, TRUNCATE, R2, 0), // cfxbr %r2, 5, %f0
                Op::ToU32 => rre(0xb39e, TRUNCATE, R2, 0), // clfxbr %r2, 5, %f0, 0
                Op::ToI64 => rre(0xb3aa, TRUNCATE, R2, 0), // cgxbr %r2, 5, %f0
                _ => rre(0xb3ae, TRUNCATE, R2, 0),         // clgxbr %r2, 5, %f0, 0
            });
            // An `int` is returned extended to 64 bits.
            match op {
                Op::ToI32 => c.extend(rre(0xb914, 0, R2, R2)), // lgfr %r2, %r2
                Op::ToU32 => c.extend(rre(0xb916, 0, R2, R2)), // llgfr %r2, %r2
                _ => {}
            }
        }
    }
    c.extend(RETURN);
    c
}

/// The functions a module calls, in the order of [`Op::ALL`].
pub fn needed(module: &Module) -> Vec<Op> {
    let mut called = vec![false; Op::ALL.len()];
    for f in &module.functions {
        for d in &f.insts {
            if let Inst::Call(name, ..) | Inst::Addr(name) = &d.inst
                && let Some(op) = Op::of_name(name)
                && !module.defines(name)
            {
                called[Op::ALL.iter().position(|&o| o == op).expect("an operation")] = true;
            }
        }
    }
    Op::ALL.into_iter().zip(called).filter(|&(_, c)| c).map(|(op, _)| op).collect()
}

/// The functions a module calls, local to its object.
pub fn functions(module: &Module) -> Vec<CompiledFunction> {
    needed(module)
        .into_iter()
        .map(|op| CompiledFunction {
            name: op.name().into(),
            linkage: Linkage::Local,
            code: code(op),
            relocs: vec![],
            align: 8,
            thumb: false,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes of the assembler (LLVM's, for a z196) for some of the
    /// functions.
    #[test]
    fn encodings() {
        // ld %f0, 0(%r3); ld %f2, 8(%r3); ld %f4, 0(%r4); ld %f6, 8(%r4);
        // sxbr %f0, %f4; std %f0, 0(%r2); std %f2, 8(%r2); br %r14
        assert_eq!(
            code(Op::Sub),
            [
                0x68, 0x00, 0x30, 0x00, 0x68, 0x20, 0x30, 0x08, 0x68, 0x40, 0x40, 0x00, 0x68, 0x60, 0x40, 0x08, 0xb3,
                0x4b, 0x00, 0x04, 0x60, 0x00, 0x20, 0x00, 0x60, 0x20, 0x20, 0x08, 0x07, 0xfe
            ]
        );
        // ...; cxbr %f0, %f4; lghi %r2, 0; ipm %r2; srl %r2, 28; br %r14
        assert_eq!(
            &code(Op::Cmp)[8..],
            [
                0x68, 0x40, 0x30, 0x00, 0x68, 0x60, 0x30, 0x08, 0xb3, 0x49, 0x00, 0x04, 0xa7, 0x29, 0x00, 0x00, 0xb2,
                0x22, 0x00, 0x20, 0x88, 0x20, 0x00, 0x1c, 0x07, 0xfe
            ]
        );
        // cxlfbr %f0, 0, %r3, 0; std...
        assert_eq!(&code(Op::FromU32)[..4], [0xb3, 0x92, 0x00, 0x03]);
        // ...; clfxbr %r2, 5, %f0, 0; llgfr %r2, %r2; br %r14
        assert_eq!(&code(Op::ToU32)[8..], [0xb3, 0x9e, 0x50, 0x20, 0xb9, 0x16, 0x00, 0x22, 0x07, 0xfe]);
        assert_eq!(&code(Op::ToF64)[8..], [0xb3, 0x45, 0x00, 0x00, 0x07, 0xfe]);
    }

    #[test]
    fn the_functions_of_libgcc_have_theirs() {
        assert_eq!(Op::of_libgcc("__addtf3"), Some(Op::Add));
        assert_eq!(Op::of_libgcc("__fixunstfdi"), Some(Op::ToU64));
        assert_eq!(Op::of_libgcc("__lttf2"), None);
        assert_eq!(Op::of_name(Op::FromU64.name()), Some(Op::FromU64));
    }

    #[test]
    fn a_module_gets_what_it_calls() {
        let m = ryvex_ir::parse::module(
            "fn @f(ptr, ptr) -> i32 {\nb0:\n  v0:ptr = param 0\n  v1:ptr = param 1\n  \
             v2:i32 = call @__ryvex_s390x_quad_cmp(v0, v1)\n  call @__ryvex_s390x_quad_add(v0, v1, v1)\n  ret v2\n}\n",
        )
        .unwrap();
        assert_eq!(needed(&m), [Op::Add, Op::Cmp]);
        assert_eq!(functions(&m).len(), 2);
    }
}
