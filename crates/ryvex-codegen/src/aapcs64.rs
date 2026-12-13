//! The call of AAPCS64 through an image of its registers, which a frontend
//! makes where the IR cannot say where an argument goes: a 128-bit float
//! (the binary128 `long double` of C on Linux) travels whole in a vector
//! register, of which a value of the IR is 64 bits at most.
//!
//! The frontend writes the argument registers and the words of the stack
//! into an image, in memory, and calls [`CALL`]`(function, image)`, a
//! function the AArch64 backend adds to the object of a module that calls
//! it (`ryvex_a64::helpers::aapcs64_call`). It loads the registers, copies
//! the words to its own stack, calls the function, and writes back the
//! registers of the results: x0 and x1 at the start of the image, q0 to q3
//! at [`Q`].

/// The name of the function that makes the call.
pub const CALL: &str = "__ryvex_aapcs64_call";

/// x0 to x7 are at 0 to 56, then x8, the address of a result in memory.
pub const X8: u32 = 64;
/// The bytes of the stack of the arguments: a multiple of 16, as an `i64`.
pub const STACK_BYTES: u32 = 72;
/// q0 to q7, 16 bytes each.
pub const Q: u32 = 80;
/// The words of the stack, from the one at sp.
pub const STACK: u32 = Q + 8 * 16;
