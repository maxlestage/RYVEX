//! The call of System V on x86-64 through an image of its registers, which
//! a frontend makes where the IR cannot say where an argument goes: a
//! vector of 16 bytes (`__attribute__((vector_size(16)))` in C) travels
//! whole in a register of SSE, of which a value of the IR is 64 bits at
//! most.
//!
//! The frontend writes the argument registers and the words of the stack
//! into an image, in memory, and calls [`CALL`]`(function, image)`, a
//! function the x86-64 backend adds to the object of a module that calls
//! it (`ryvex_x64::helpers::sysv_call`). It loads the registers, copies the
//! words to its own stack, sets `al` to 8 (the bound a function with
//! variable arguments may be given), calls the function, and writes back
//! the registers of the results: rax and rdx at the start of the image,
//! xmm0 and xmm1 whole at [`XMM`]; or, with AVX, [`CALL_YMM`], whose image
//! has the ymm registers whole.

/// The name of the function that makes the call.
pub const CALL: &str = "__ryvex_sysv_call";

/// rdi, rsi, rdx, rcx, r8 and r9 are at 0 to 40.
pub const INT: u32 = 0;
/// The bytes of the stack of the arguments: a multiple of 16, as an `i64`.
pub const STACK_BYTES: u32 = 48;
/// xmm0 to xmm7, 16 bytes each.
pub const XMM: u32 = 64;
/// The words of the stack, from the one at rsp.
pub const STACK: u32 = XMM + 8 * 16;

/// The same call for a build with AVX, when a vector of 32 bytes is among
/// the arguments or the results: whole in a ymm register, which the image
/// of [`CALL_YMM`] holds whole, 32 bytes each from [`YMM`] (xmm0 and xmm1
/// of the results there, as ymm0 and ymm1), the words of the stack after
/// them. Never on the stack: the convention wants such a vector at a
/// multiple of 32 bytes, which the stack of the call is not.
pub const CALL_YMM: &str = "__ryvex_sysv_call_ymm";
/// ymm0 to ymm7, 32 bytes each.
pub const YMM: u32 = 64;
/// The words of the stack in the image of [`CALL_YMM`].
pub const STACK_YMM: u32 = YMM + 8 * 32;
