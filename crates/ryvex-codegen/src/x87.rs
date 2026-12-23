//! The `long double` of x86-64 and i686 Linux, the 80-bit extended type of
//! x87, which the IR has no value for: the C front-end holds one in two
//! integers (the 10 bytes of the value in memory, then padding) and
//! computes with the small functions here, written in machine code, which
//! the backends of the two targets add to the object of a module that
//! calls them ([`functions`]), local to it.
//!
//! Every operand is in memory, by its address, as x87 reads it: the
//! arithmetic and the conversions write their result at the address given
//! first (`out`), the comparison gives a number. The instructions are
//! those of x87 (`fld`, `faddp`, `fucomip`, `fild`, `fistp`...), in the
//! precision and rounding the control word of the system has (64 bits of
//! significand, to nearest), but for the conversions to integers, which
//! truncate: the control word is changed for the `fistp` and put back.
//! Two functions carry a value in st0, where the C convention returns a
//! `long double`: [`Op::Return`] loads one there just before the function
//! returns, [`Op::Result`] stores the one a call returned there, just after
//! the call.
//!
//! The code is the same in both modes: a prologue puts the arguments in
//! edx, ecx and eax (from rdi, rsi and rdx on x86-64, from the stack on
//! i686), and the rest addresses memory through those registers and esp,
//! which x86-64 encodes the same way. They write only registers a call may
//! overwrite.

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
    /// when unordered (a NaN).
    Cmp,
    /// `(out, p)`: the `float` at `p` as a `long double`.
    FromF32,
    FromF64,
    /// `(out, p)`: the `int` at `p`.
    FromI32,
    /// `(out, p)`: the `long long` at `p`.
    FromI64,
    /// `(out, p)`: the `unsigned long long` at `p`.
    FromU64,
    /// `(out, a)`: `*a` as a `float` (rounded as the control word says).
    ToF32,
    ToF64,
    /// `(out, a)`: `*a` truncated to an `int`.
    ToI32,
    /// `(out, a)`: truncated to a `long long`.
    ToI64,
    /// `(out, a)`: truncated to an `unsigned long long`.
    ToU64,
    /// `(a)`: loads `*a` in st0, where the function that calls it returns
    /// it.
    Return,
    /// `(out)`: stores st0, the result of the call just made, at `out`.
    Result,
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
        Op::FromI64,
        Op::FromU64,
        Op::ToF32,
        Op::ToF64,
        Op::ToI32,
        Op::ToI64,
        Op::ToU64,
        Op::Return,
        Op::Result,
    ];

    /// The name of its function.
    pub fn name(self) -> &'static str {
        match self {
            Op::Add => "__ryvex_x87_add",
            Op::Sub => "__ryvex_x87_sub",
            Op::Mul => "__ryvex_x87_mul",
            Op::Div => "__ryvex_x87_div",
            Op::Cmp => "__ryvex_x87_cmp",
            Op::FromF32 => "__ryvex_x87_from_f32",
            Op::FromF64 => "__ryvex_x87_from_f64",
            Op::FromI32 => "__ryvex_x87_from_i32",
            Op::FromI64 => "__ryvex_x87_from_i64",
            Op::FromU64 => "__ryvex_x87_from_u64",
            Op::ToF32 => "__ryvex_x87_to_f32",
            Op::ToF64 => "__ryvex_x87_to_f64",
            Op::ToI32 => "__ryvex_x87_to_i32",
            Op::ToI64 => "__ryvex_x87_to_i64",
            Op::ToU64 => "__ryvex_x87_to_u64",
            Op::Return => "__ryvex_x87_return",
            Op::Result => "__ryvex_x87_result",
        }
    }

    pub fn of_name(name: &str) -> Option<Op> {
        Op::ALL.into_iter().find(|op| op.name() == name)
    }

    /// The number of its arguments, all addresses.
    pub fn arity(self) -> usize {
        match self {
            Op::Add | Op::Sub | Op::Mul | Op::Div => 3,
            Op::Return | Op::Result => 1,
            _ => 2,
        }
    }
}

const RET: u8 = 0xc3;
/// `fld tword [ecx]`, `fld tword [edx]`, `fld tword [eax]`.
const FLD_ECX: [u8; 2] = [0xdb, 0x29];
const FLD_EDX: [u8; 2] = [0xdb, 0x2a];
const FLD_EAX: [u8; 2] = [0xdb, 0x28];
/// `fstp tword [edx]`.
const FSTP_EDX: [u8; 2] = [0xdb, 0x3a];

/// The prologue: the arguments in edx, ecx and eax, in that order.
fn prologue(n: usize, bits64: bool) -> Vec<u8> {
    let mut c = vec![];
    if bits64 {
        if n > 2 {
            c.extend([0x48, 0x89, 0xd0]); // mov rax, rdx
        }
        c.extend([0x48, 0x89, 0xfa]); // mov rdx, rdi
        if n > 1 {
            c.extend([0x48, 0x89, 0xf1]); // mov rcx, rsi
        }
    } else {
        c.extend([0x8b, 0x54, 0x24, 0x04]); // mov edx, [esp + 4]
        if n > 1 {
            c.extend([0x8b, 0x4c, 0x24, 0x08]); // mov ecx, [esp + 8]
        }
        if n > 2 {
            c.extend([0x8b, 0x44, 0x24, 0x0c]); // mov eax, [esp + 12]
        }
    }
    c
}

/// A store of st0 that truncates (`fistp`, whose bytes are `store`): the
/// control word with the rounding toward zero for it, then the one there
/// was. Writes eax and 8 bytes below the stack pointer (4 on i686), which
/// it takes.
fn truncating(store: [u8; 2]) -> Vec<u8> {
    let mut c = vec![
        0x50, // push eax
        0xd9, 0x3c, 0x24, // fnstcw [esp]
        0x0f, 0xb7, 0x04, 0x24, // movzx eax, word [esp]
        0x80, 0xcc, 0x0c, // or ah, 0x0c: toward zero
        0x66, 0x89, 0x44, 0x24, 0x02, // mov [esp + 2], ax
        0xd9, 0x6c, 0x24, 0x02, // fldcw [esp + 2]
    ];
    c.extend(store);
    c.extend([0xd9, 0x2c, 0x24]); // fldcw [esp]
    c.push(0x58); // pop eax
    c
}

/// The machine code of a function, for x86-64 (`bits64`) or i686.
pub fn code(op: Op, bits64: bool) -> Vec<u8> {
    let mut c = prologue(op.arity(), bits64);
    match op {
        Op::Add | Op::Sub | Op::Mul | Op::Div => {
            c.extend(FLD_ECX);
            c.extend(FLD_EAX);
            // faddp, fsubp, fmulp, fdivp st(1), st: st(1) = st(1) op st.
            let modrm = match op {
                Op::Add => 0xc1,
                Op::Mul => 0xc9,
                Op::Sub => 0xe9,
                _ => 0xf9,
            };
            c.extend([0xde, modrm]);
            c.extend(FSTP_EDX);
        }
        Op::Cmp => {
            c.extend(FLD_ECX);
            c.extend(FLD_EDX); // st = *a, st(1) = *b
            c.extend([0x31, 0xc0]); // xor eax, eax
            c.extend([0xdf, 0xe9]); // fucomip st, st(1)
            c.extend([0xdd, 0xd8]); // fstp st(0)
            c.extend([0x7a, 0x0b]); // jp: unordered
            c.extend([0x77, 0x06]); // ja: greater
            c.extend([0x72, 0x01]); // jb: less
            c.push(RET); // equal: 0
            c.extend([0xb0, 0x01, RET]); // mov al, 1
            c.extend([0xb0, 0x02, RET]); // mov al, 2
            c.extend([0xb0, 0x03]); // mov al, 3
        }
        Op::FromF32 | Op::FromF64 | Op::FromI32 | Op::FromI64 => {
            c.extend(match op {
                Op::FromF32 => [0xd9, 0x01], // fld dword [ecx]
                Op::FromF64 => [0xdd, 0x01], // fld qword [ecx]
                Op::FromI32 => [0xdb, 0x01], // fild dword [ecx]
                _ => [0xdf, 0x29],           // fild qword [ecx]
            });
            c.extend(FSTP_EDX);
        }
        Op::FromU64 => {
            c.extend([0xdf, 0x29]); // fild qword [ecx]
            c.extend([0xf6, 0x41, 0x07, 0x80]); // test byte [ecx + 7], 0x80
            c.extend([0x74, 0x08]); // jz: not above 2^63
            c.extend([0xc7, 0x02, 0x00, 0x00, 0x80, 0x5f]); // mov dword [edx], 2^64 as a float
            c.extend([0xd8, 0x02]); // fadd dword [edx]: exact, 64 bits at most
            c.extend(FSTP_EDX);
        }
        Op::ToF32 | Op::ToF64 => {
            c.extend(FLD_ECX);
            c.extend(if op == Op::ToF32 { [0xd9, 0x1a] } else { [0xdd, 0x1a] }); // fstp dword / qword [edx]
        }
        Op::ToI32 | Op::ToI64 => {
            c.extend(FLD_ECX);
            // fistp dword / qword [edx]
            c.extend(truncating(if op == Op::ToI32 { [0xdb, 0x1a] } else { [0xdf, 0x3a] }));
        }
        Op::ToU64 => {
            // From 2^63 up, the value less 2^63 (exact), then its bit 63
            // set again.
            c.extend(FLD_ECX);
            c.extend([0xc7, 0x02, 0x00, 0x00, 0x00, 0x5f]); // mov dword [edx], 2^63 as a float
            c.extend([0xd9, 0x02]); // fld dword [edx]: st = 2^63, st(1) = *a
            c.extend([0x31, 0xc9]); // xor ecx, ecx
            c.extend([0xdb, 0xf1]); // fcomi st, st(1)
            c.extend([0x77, 0x09]); // ja: below 2^63
            c.extend([0xde, 0xe9]); // fsubp st(1), st
            c.extend([0xb9, 0x00, 0x00, 0x00, 0x80]); // mov ecx, 1 << 31
            c.extend([0xeb, 0x02]); // jmp
            c.extend([0xdd, 0xd8]); // fstp st(0)
            c.extend(truncating([0xdf, 0x3a])); // fistp qword [edx]
            c.extend([0x31, 0x4a, 0x04]); // xor [edx + 4], ecx
        }
        Op::Return => c.extend(FLD_EDX),
        Op::Result => c.extend(FSTP_EDX),
    }
    c.push(RET);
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

/// The functions a module calls, compiled for x86-64 (`bits64`) or i686,
/// local to its object.
pub fn functions(module: &Module, bits64: bool) -> Vec<CompiledFunction> {
    needed(module)
        .into_iter()
        .map(|op| CompiledFunction {
            name: op.name().into(),
            linkage: Linkage::Local,
            code: code(op, bits64),
            relocs: vec![],
            align: 16,
            thumb: false,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes of the assembler (GNU as, Intel syntax) for each function
    /// on x86-64; the body is the same on i686, after its prologue.
    #[test]
    fn encodings() {
        // mov rax, rdx; mov rdx, rdi; mov rcx, rsi; fld tword [rcx];
        // fld tword [rax]; fsubp st(1), st; fstp tword [rdx]; ret
        assert_eq!(
            code(Op::Sub, true),
            [0x48, 0x89, 0xd0, 0x48, 0x89, 0xfa, 0x48, 0x89, 0xf1, 0xdb, 0x29, 0xdb, 0x28, 0xde, 0xe9, 0xdb, 0x3a, RET]
        );
        // mov edx, [esp + 4]; fld tword [edx]; ret
        assert_eq!(code(Op::Return, false), [0x8b, 0x54, 0x24, 0x04, 0xdb, 0x2a, RET]);
        assert_eq!(code(Op::Result, true), [0x48, 0x89, 0xfa, 0xdb, 0x3a, RET]);
        let i686 = code(Op::ToI64, false);
        assert_eq!(&i686[..8], [0x8b, 0x54, 0x24, 0x04, 0x8b, 0x4c, 0x24, 0x08]);
        assert_eq!(&i686[8..], &code(Op::ToI64, true)[6..]);
    }

    /// The jumps of the comparison land on their `mov al`.
    #[test]
    fn the_comparison_gives_its_numbers() {
        let c = code(Op::Cmp, true);
        let at = c.windows(2).position(|w| w == [0x7a, 0x0b]).unwrap();
        // Where a short jump at `j` of `code` lands.
        let land = |code: &[u8], j: usize| j + 2 + code[j + 1] as usize;
        assert_eq!(&c[land(&c, at)..land(&c, at) + 2], [0xb0, 0x03]);
        assert_eq!(&c[land(&c, at + 2)..land(&c, at + 2) + 2], [0xb0, 0x02]);
        assert_eq!(&c[land(&c, at + 4)..land(&c, at + 4) + 2], [0xb0, 0x01]);
        assert_eq!(c[at + 6], RET);
        let u = code(Op::ToU64, true);
        let ja = u.windows(2).position(|w| w == [0x77, 0x09]).unwrap();
        assert_eq!(&u[land(&u, ja)..land(&u, ja) + 2], [0xdd, 0xd8]);
        let jmp = u.windows(2).position(|w| w == [0xeb, 0x02]).unwrap();
        assert_eq!(u[land(&u, jmp)], 0x50);
        let f = code(Op::FromU64, true);
        let jz = f.windows(2).position(|w| w == [0x74, 0x08]).unwrap();
        assert_eq!(&f[land(&f, jz)..land(&f, jz) + 2], FSTP_EDX);
    }

    #[test]
    fn a_module_gets_what_it_calls() {
        let m = ryvex_ir::parse::module(
            "fn @f(ptr, ptr) {\nb0:\n  v0:ptr = param 0\n  v1:ptr = param 1\n  \
             v2:i32 = call @__ryvex_x87_cmp(v0, v1)\n  call @__ryvex_x87_return(v1)\n  ret\n}\n",
        )
        .unwrap();
        assert_eq!(needed(&m), [Op::Cmp, Op::Return]);
        assert_eq!(functions(&m, false).len(), 2);
    }
}
