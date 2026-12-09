//! WebAssembly to RYVEX: an ahead-of-time compiler from `.wasm` modules to
//! native code through the RYVEX IR, for every language that compiles to
//! WebAssembly (C and C++ with `clang --target=wasm32`, Rust, Zig, TinyGo,
//! AssemblyScript...).
//!
//! [`decode`] reads a binary into a [`WasmModule`]; [`translate`] turns it into
//! a module of the IR, which the RYVEX optimizer and backends take as any
//! other; [`import`] does both.
//!
//! # The translation
//!
//! - Values: `i32`, `i64`, `f32` and `f64` are the IR types of the same names;
//!   `funcref` and `externref` are `ptr`s (null is 0).
//! - SSA form: the operand stack and the locals are tracked as SSA values
//!   while the body is read; the merges of `block`, `if` and `loop` get phis
//!   (only for the locals that differ, and at a loop header only for the
//!   locals the loop writes); the phis that turn out to be trivial are
//!   removed at the end. No slot is used, so no optimizer pass is needed.
//! - Control: each `block`, `loop` and `if` maps to IR blocks; `br_table` is a
//!   `switch`; `unreachable` and every failed check is a `trap`.
//! - Numbers: wasm semantics exactly. Integer division traps on zero and on
//!   `MIN / -1`; conversions from floats trap on NaN and out of range ones;
//!   the saturating ones are the IR casts (which saturate, NaN giving 0).
//!   `clz`, `ctz`, `popcnt`, rotations, `abs`, `neg`, `copysign`, `min`,
//!   `max`, `ceil`, `floor`, `trunc` and `nearest` are expanded into integer
//!   and float operations of the IR; `sqrt` is its `fsqrt`. `f32` and `f64`
//!   constants keep their exact bits, NaN payloads included.
//! - Linear memory: one writable data object, `__wasm_memory`, holds the
//!   initial pages, the active data segments already written in it, and the
//!   room for `memory.grow` ([`Options::memory_growth_pages`]) as zeros after
//!   its bytes ([`ryvex_ir::Data::zeros`]): a reservation of the 4 GiB of
//!   wasm32 costs nothing in an executable. Growing past it gives -1, as a
//!   host without memory does. With [`Options::memory_image`], those bytes are
//!   in a read-only object the native `main` copies first, and the memory is
//!   zeros only: no object file holds it either. Each load and store checks
//!   `address + offset + size <= current size` and traps otherwise, unless
//!   [`Options::bounds_checks`] is off.
//! - Globals: an immutable global becomes its constant; a mutable one is an
//!   8-byte data object.
//! - Tables and references: a function reference is the address of a
//!   16-byte descriptor (`__wasm_ref<N>`: the address of the function, then
//!   the number of its signature). A table is an array of such addresses;
//!   `call_indirect` traps on an index out of the table, a null element and a
//!   signature that is not the expected one (structurally equal signatures
//!   share their number).
//! - Functions: an exported function keeps its export name (with export
//!   linkage); the others are local, named `__wasm_f<N>` (plus their name in
//!   the "name" section). With an entry point (see [`Entry`]), a native
//!   `main` runs the start function, then the export `_start` or `main`, and
//!   returns its result; the exports named `main` and `_start` are then
//!   renamed `__wasm_export_main` and `__wasm_export__start`.
//! - Imports: see [`ImportPolicy`] and the `runtime` module: WASI preview 1
//!   without a file system (with [`Options::system`], the arguments, the
//!   environment, the input and the clocks of the process: what the
//!   runtime of Go needs with `GOOS=wasip1`), RYVEX's own host functions
//!   `env.write` and `env.exit` (what the RYVEX WebAssembly backend
//!   imports), or external symbols.
//!
//! What is not supported gives an error that names it: SIMD, threads,
//! exceptions, tail calls, multiple memories, 64-bit memories, GC types,
//! imported globals.

pub mod decode;
mod func;
mod numeric;
mod runtime;
mod translate;

pub use decode::{FuncType, ValType, WasmModule, decode};

use std::fmt;

/// An error: a malformed or invalid module, or a feature RYVEX does not
/// support.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub message: String,
}

impl Error {
    pub fn new(message: impl Into<String>) -> Error {
        Error { message: message.into() }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

/// Which function the native `main` runs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Entry {
    /// The export `_start` (WASI commands) if there is one, else the export
    /// `main` (called with `argc = 0, argv = 0` if it takes them); without
    /// either, a `main` that only runs the start function if there is one,
    /// and no `main` at all otherwise.
    #[default]
    Auto,
    /// This export.
    Export(String),
    /// No native `main` (for objects and libraries): the start function, if
    /// any, is exported as `__wasm_start`, to be called once first.
    None,
}

/// What imported functions become.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ImportPolicy {
    /// Only the functions RYVEX implements (WASI, and `env.write` /
    /// `env.exit` with [`Options::host_env`]); any other is an error.
    #[default]
    Error,
    /// The others are calls to external symbols of the same name (`env.foo`
    /// calls `foo`), for objects linked with other code; the memory is then
    /// exported as `__wasm_memory` so that this code can reach it.
    External,
}

/// How to translate a module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// Check each access to linear memory and trap outside it, as wasm
    /// does. Without, an access out of the memory is undefined.
    pub bounds_checks: bool,
    /// Pages reserved after the initial ones for `memory.grow`, when the
    /// module uses it (bounded by the maximum the module declares, or by
    /// the 65536 pages of wasm32). The reservation is zeros after the bytes
    /// of the memory: an executable RYVEX links does not hold them (the
    /// system gives the pages as the program writes in them), an object
    /// file does, and the interpreter and the JIT ask the system for them.
    pub memory_growth_pages: u32,
    /// Elements reserved after the initial ones for `table.grow`, when the
    /// module uses it (bounded by the declared maximum).
    pub table_growth: u32,
    pub entry: Entry,
    pub imports: ImportPolicy,
    /// `env.write(i32 fd, i32 ptr, i64 len) -> i64` and `env.exit(i32)`, the
    /// imports of the RYVEX WebAssembly backend, are `sys write` and `sys
    /// exit`.
    pub host_env: bool,
    /// The seed of the bytes WASI `random_get` gives (a deterministic
    /// sequence), without [`Options::system`].
    pub random_seed: u64,
    /// The WASI functions reach the process the program runs in: its
    /// arguments and environment (the native `main` is then `main(i32 argc,
    /// ptr argv)`, the environment following `argv` as on Linux), the
    /// clocks, the random bytes of the system, its standard input, and
    /// `poll_oneoff` sleeps. Without it a program is reproducible: no
    /// arguments, no environment, an empty input, clocks at 0, the seeded
    /// random bytes; `main` takes nothing, so the interpreter runs it.
    pub system: bool,
    /// The first bytes of the memory (its data segments) are kept in a
    /// read-only object, `__wasm_memory_image`, which the native `main`
    /// copies into the memory when the program starts; the memory is then
    /// made of zeros only. For the object files that cannot hold an object
    /// whose zeros are out of the file after its bytes (those of macOS and
    /// Windows), where a large reservation would be written out. Only with
    /// a native `main`: a module without an entry keeps its bytes in place.
    pub memory_image: bool,
    /// The byte order of the target the module is compiled for (or
    /// interpreted with). The linear memory of WebAssembly and the
    /// structures of WASI in it are little-endian: for a big-endian target
    /// each load and store of more than a byte reverses the bytes. The data
    /// the translation adds for itself (globals, tables, lengths) is in the
    /// order of the target.
    pub byte_order: ryvex_ir::ByteOrder,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            bounds_checks: true,
            memory_growth_pages: 256,
            table_growth: 1024,
            entry: Entry::Auto,
            imports: ImportPolicy::Error,
            host_env: true,
            random_seed: 0x5eed,
            system: false,
            memory_image: false,
            byte_order: ryvex_ir::ByteOrder::Little,
        }
    }
}

/// Translates a decoded module into a module of the IR (verified).
pub fn translate(module: &WasmModule, options: &Options) -> Result<ryvex_ir::Module, Error> {
    translate::module(module, options)
}

/// Decodes and translates a `.wasm` binary.
pub fn import(bytes: &[u8], options: &Options) -> Result<ryvex_ir::Module, Error> {
    translate(&decode(bytes)?, options)
}
