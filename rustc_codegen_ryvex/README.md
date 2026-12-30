# rustc_codegen_ryvex

A codegen backend for rustc that compiles Rust through RYVEX instead of LLVM:
the MIR of every function is lowered to the RYVEX IR, optimized by `ryvex-opt`
(`-C opt-level=0` → O0, `1`/`s`/`z` → O1, `2`/`3` → O2) and compiled by the
RYVEX backend of the target: x86-64, AArch64, RISC-V 64, LoongArch 64 or
PowerPC 64 (little-endian), on Linux. The standard library stays the one
rustup ships (compiled by LLVM); both sides call each other through the C and
Rust calling conventions of the target (System V, AAPCS64, LP64D, ELFv2).

On x86-64, arguments follow System V as LLVM does: structures of up to two
eightbytes in the registers of their classes (integer, SSE or one of each),
structures larger than 16 bytes or that do not find registers for all their
eightbytes copied on the stack at their alignment while the next arguments
keep taking the registers left, 128-bit integers in two registers or whole
on the stack at 16 bytes when only one is left, `i8`/`i16` arguments
extended to 32 bits by the caller, and the address of a result in memory
given back in `rax`. On every target, the two halves of a pair that holds a
128-bit integer (`(u8, u128)` in the Rust convention) go as two arguments,
the 128-bit one where the convention puts such an integer.

It needs the nightly pinned in `rust-toolchain.toml`, with `rustc-dev`; it is
not a member of the stable workspace.

```sh
cd rustc_codegen_ryvex
cargo build --release
rustc +nightly-2026-12-08 -Zcodegen-backend=$PWD/target/release/librustc_codegen_ryvex.so \
    --edition 2024 hello.rs
```

For a Cargo project, `ryvex compiler use ryvex` then `ryvex build` (which
builds with `-C panic=abort`, right on every target), or
`RUSTFLAGS="-Zcodegen-backend=..." cargo +nightly-2026-12-08 build`.

## Panics

On every target (x86-64, AArch64, RISC-V, LoongArch and PowerPC) a panic
unwinds, with `-C panic=unwind` or without the option (it is the default of
rustc): through the frames RYVEX
compiles as through those of the standard library. Destructors run,
`catch_unwind` and `JoinHandle::join` stop the panic, `resume_unwind` throws
it again.

A call that may unwind, in a function with something to clean up, is an
`invoke` of the RYVEX IR: its landing block (`landingpad cleanup`) keeps the
exception in a slot of the frame and goes on with the cleanup blocks of the
MIR, which end with `resume`. Where rustc says a panic goes no further (out
of an `extern "C"` function, out of a destructor that runs for another
panic), the landing block calls `panic_cannot_unwind` or `panic_in_cleanup`
and the program aborts, as with LLVM. `catch_unwind` is an `invoke` whose
landing block catches everything and calls the function given for that. The
personality is `rust_eh_personality` of the standard library; it reads the
`.eh_frame` and `.gcc_except_table` RYVEX writes.

`-C panic=abort` builds smaller code: no landing blocks, no tables to walk.

On PowerPC, the unwinder of the musl target (LLVM's libunwind) gives back
the general registers the frames it crosses saved, not the float ones: a
function with a landing block keeps no value in f14 to f31 across the calls
that unwind to it, and saves them all for its caller.

## Assembly

On x86-64, AArch64 and RISC-V, the assembler of RYVEX (`ryvex-asm`) takes the
three kinds of it, in the syntax of Intel or of AT&T on x86-64:

- `asm!` in a function: the operands in registers of a class or of a name
  with their modifiers, `out`, `lateout`, `inout`, `const`, `sym`, `label`,
  `clobber_abi` and the options. Vectors of 16 bytes are values, those of 32
  with `-C target-feature=+avx`.
- `global_asm!`, and the functions that are assembly alone
  (`#[unsafe(naked)]`): an object joined to that of the crate, each of which
  sees the symbols of the other.

What the assembler does not know in `asm!` is said when the crate is
compiled, with a warning, and traps if it is reached; in the others, it is an
error.

## Other architectures

The backend follows the target of the session. The static musl targets are the
ones that are tested; `rust-lld`, which rustup ships, links them without a
cross toolchain:

```sh
rustup +nightly-2026-12-08 target add aarch64-unknown-linux-musl riscv64gc-unknown-linux-musl \
    loongarch64-unknown-linux-musl powerpc64le-unknown-linux-musl
rustc +nightly-2026-12-08 -Zcodegen-backend=$PWD/target/release/librustc_codegen_ryvex.so \
    --edition 2024 --target aarch64-unknown-linux-musl -C linker=rust-lld hello.rs
rustc +nightly-2026-12-08 -Zcodegen-backend=$PWD/target/release/librustc_codegen_ryvex.so \
    --edition 2024 --target riscv64gc-unknown-linux-musl -C linker=rust-lld \
    -C target-feature=+crt-static hello.rs
rustc +nightly-2026-12-08 -Zcodegen-backend=$PWD/target/release/librustc_codegen_ryvex.so \
    --edition 2024 --target loongarch64-unknown-linux-musl -C linker=rust-lld \
    -C target-feature=+crt-static hello.rs
rustc +nightly-2026-12-08 -Zcodegen-backend=$PWD/target/release/librustc_codegen_ryvex.so \
    --edition 2024 --target powerpc64le-unknown-linux-musl -C linker=rust-lld \
    -C link-arg=--no-power10-stubs hello.rs
qemu-aarch64 ./hello
```

`riscv64gc-unknown-linux-musl` and `loongarch64-unknown-linux-musl` link
dynamically by default and then ask the linker for `-lgcc_s` and `-lc`, which
rustup does not ship: `+crt-static` makes them use the self-contained musl, as
the AArch64 and PowerPC targets do by default.

On PowerPC the code of RYVEX keeps no TOC pointer, and the standard library
does: the linker puts a stub between the two. `--no-power10-stubs` makes lld
write stubs that every 64-bit PowerPC runs; without the option they use
instructions of POWER10 (`qemu-ppc64le` emulates POWER9 by default).

What differs from x86-64:
- arguments follow AAPCS64 (structures up to 16 bytes in registers, homogeneous
  float aggregates, packed on the stack when the float registers run out,
  larger ones by reference, the result address in `x8`, 128-bit integers in
  an even pair of registers or 16-byte aligned on the stack), LP64D on
  RISC-V and LoongArch (floats that overflow into integer registers, narrow
  integers extended by the caller, variable arguments in integer registers,
  structures and 128-bit integers split between the last register and the
  stack) and ELFv2 on PowerPC (a doubleword of the parameter area for each
  argument, with its integer register or the next of thirteen float
  registers; integers extended to the doubleword; variable floats in the
  integer registers; a structure of several `f32` packed two to a
  doubleword, for which the parameters change places so that each integer
  keeps the register of its doubleword, and whose floats past the float
  registers go by doublewords in the integer registers or on the stack;
  among variable arguments such a structure is the doublewords of its bytes,
  where `va_arg` reads them);
- atomic operations call the helpers of `ryvex_a64::helpers`,
  `ryvex_rv64::helpers`, `ryvex_la64::helpers` and `ryvex_ppc64::helpers`
  (`ldaxr`/`stlxr` loops; `amoswap`, `amoadd` and `lr`/`sc` loops; `ll`/`sc`
  loops; `lwarx`/`stwcx.` loops and their 1, 2 and 8 byte forms; on RISC-V
  and LoongArch, on the containing word for 1 and 2 bytes);
- the vectors of 8, 16 and 32 bytes of the `simd_*` intrinsics are computed
  whole on x86-64 with SSE2 and on AArch64: comparisons, masks, choices,
  sums, products, bits, a lane read or written (`tests/programs/simd.rs`):
  a hash table of the standard library looks at the 16 bytes of a group at
  once. The other intrinsics on vectors, all of them, run lane by lane, as
  they all do on the other architectures (LSX in the hash tables of
  LoongArch); `std::simd` has what it needs.

## Libraries

The code is of the kind that `-C relocation-model` asks for, as LLVM's: that
of a program when the crate is one, else that of a shared library, where an
`rlib` may end. The addresses of what another module may define are read from
the global offset table, the symbols that rustc hides are hidden, and the
data that hold addresses are read-only once loaded. So `dylib`, `cdylib` and
`proc-macro` crates work, rustc itself loading the last.

A thread-local static is a variable of ELF (`.tdata`, `.tbss`), reached as
clang does from the crate that defines it or from another, whose generic
functions name it: local-exec and initial-exec in a program, the dynamic
models in a library, which the linker relaxes when it ends in a program.
`-Z tls-model` asks for another.

`-C lto` is without effect, and said so: RYVEX optimizes each crate alone, and
the crates are linked as without it.

## Workers

`RYVEX_WORKERS=host:port,...` has `ryvex worker`, on other machines or on this
one, optimize and compile the crates: Cargo builds as many at once as `-j`
says, and each goes whole to the first worker that is free. rustc and the
lowering of the MIR stay here. The worker must be built from the same sources
as the backend; it holds what it compiled, for the next build that asks for
it. The object is the one made here, byte for byte. A build whose workers
fail, are busy or are others does the work itself; `RYVEX_EXPLAIN=1` says who
compiled each crate, and `ryvex help worker` the keys and the rest.

RYVEX itself, built by Cargo on a machine of 4 cores with a worker on the same
one: 128 s of CPU time for the build instead of 318, and 99 s when the worker
held the crates.

## Alignment

Each load and store says the alignment rustc knows of its address when it
is below the size of the access (`ryvex_ir::Function::align`), as
rustc_codegen_llvm gives it to LLVM: a place is aligned as its layout, a
field as its place and its offset allow (so the fields of a
`#[repr(packed)]` or `#[repr(packed(N))]` structure, and what is projected
from them, say 1 or N), an element of an array as the array and the
multiples of its size, what a pointer points to as its type;
`unaligned_volatile_load` and `unaligned_volatile_store` say 1. The copies
of values in memory say what their two places allow, and on RISC-V, whose
backend splits the accesses less aligned than their size, they are made of
pieces no wider than that alignment, as LLVM copies there. A value that a
function takes by pointer and that a packed field holds is copied first to
a place aligned as its type wants. An access that is aligned says nothing,
and the backends of x86-64, AArch64, LoongArch and PowerPC take the others
whole: their code for the programs of `tests/programs` is the same byte for
byte as without the alignments (on RISC-V, the copies of values aligned
below 8 bytes are of narrower pieces). `tests/programs/packed.rs` reads and writes
integers, floats, pointers, slices, 128-bit integers and enums at odd
offsets, through references and raw pointers (`read_unaligned`,
`write_unaligned`), in arrays and in values passed and returned.

## Incremental builds: the store of RYVEX

The backend shares RYVEX Build Predictor and RYVEX Cache Intelligence with
`ryvex ir build` and `ryvex cc` (`ryvex_cache::incremental`): once the MIR
of every item of the crate is lowered, the fingerprint of each function
(its code in a canonical form, the callees that can be inlined into it, the
data it reads, the target, the level, the version) says which functions are
compiled again and why, and the optimizer and the backend of the target look
up the content-addressed store before they work on a function, under a key
that is exactly what that work reads. Only the functions whose key misses
are optimized and compiled, and what they make is kept. The object is the
same, byte for byte, as without the store.

```sh
RYVEX_CACHE=session RUSTFLAGS="-Zcodegen-backend=$PWD/target/release/librustc_codegen_ryvex.so" \
    cargo +nightly-2026-12-08 build
RYVEX_CACHE=session RYVEX_EXPLAIN=1 cargo +nightly-2026-12-08 build   # what is compiled again, and why
```

The store is the one of every cache of RYVEX, under `RYVEX_HOME`
(`~/.ryvex/store`), and follows the same rules (`RYVEX_CACHE`):
ephemeral by default, so that nothing outlives the rustc that made it and
the build is the one it always was; `session` until the terminal session that
ran Cargo ends (12 hours at most after the last use), `ttl=2h` two hours
after the last use; 7 days at most, within the budget of `RYVEX_CACHE_MAX`
(2 GiB). The builds sweep it at most once a minute, an entry past its time is
never served, `ryvex clean` destroys it. `ryvex build` passes the policy of
its environment on to the backend. Every crate of the window shares what it
has in common with the others: a project built again after `cargo clean`,
a dependency built for another project, the instances of the standard
library two crates both make. The keys hold the version of RYVEX and the
file of this library (its path, size and time): a backend built again
reuses nothing of the one before, and says so.

rustc's own incremental compilation (`-C incremental`, the default of the
`dev` profile of Cargo) keeps the work of its front-end, and the codegen units
that did not change. This backend puts every codegen unit of a crate into one
module, and lowers them all again; the store takes over from there, inside the
crate that changed and across clean builds and projects: with both, an edit
costs the front-end of what changed, the lowering of the crate, its
fingerprints and the code of the functions the edit reaches.

The data the backend makes of constants are named after what they hold
(`__ryvex_const.<digest>`), not numbered: an edit that adds a string does not
rename the constants of the rest of the crate, nor change the code that reads
them. Each entry carries a checksum: an entry damaged on the disk is a miss,
compiled again and replaced.

`RYVEX_EXPLAIN=1` prints, for each crate, what the predictor expects (each
function to compile again, and why), then the functions reused and compiled;
`RYVEX_EXPLAIN=all` adds a line for each function after the build (reused, or
compiled and why). Functions are named as rustc writes their instances
(`<Vec<u8> as Drop>::drop`), not by their symbols:

```
ryvex predicts for /src/crates/ryvex-codegen/src/lib.rs (crate ryvex_codegen, rlib) (x86_64-linux, -O2), cache session (...):
  compile again: 7 of 4923 functions
    @elf::write_object          @elf::write_object_with can be inlined here and changed, through @elf::sym_bytes
    @elf::write_object_with     @elf::sym_bytes changed, and it can be inlined here
    ...
     ryvex rustc /src/crates/ryvex-codegen/src/lib.rs (crate ryvex_codegen, rlib): machine code: 1360 functions reused, 1 compiled · optimizer: 6407 reused, 2 done · 1.01s
```

Measured on a Cargo workspace of 4 crates of RYVEX (`ryvex-ir`,
`ryvex-opt`, `ryvex-codegen`, `ryvex-x64`, 27 000 lines) and a program that
uses them, on a shared machine of 4 cores (CPU time of Cargo and rustc,
medians of 3 runs, each with a store of its own; `CARGO_INCREMENTAL=0`
unless said; the edit changes one line of one function of `ryvex-codegen`,
which Cargo builds again with `ryvex-x64` and the program):

| Build | `dev` (-O0) | `release` (-O2) |
| --- | ---: | ---: |
| clean, without the store | 7.4 s | 12.9 s |
| clean, first with the store (it fills it) | 9.7 s | 15.7 s |
| clean again after `cargo clean`, the store full | 6.7 s (100 % reused) | 9.8 s (100 % reused) |
| the edit, without the store | 3.6 s | 6.1 s |
| the edit, with the store | 3.4 s (10 compiled of 6 033) | 4.8 s (1 compiled of 1 361) |
| the edit, `-C incremental` alone | 2.2 s | 4.5 s |
| the edit, `-C incremental` and the store | 2.1 s (1 compiled) | 3.3 s (1 compiled) |
| LLVM: clean, the edit, the edit with `-C incremental` | 9.5, 4.6, 0.9 s | 44.4, 18.6, 1.9 s |

The part of the backend that the store serves (from the fingerprints to the
object, summed over the crates) takes 3.1 s instead of 10.7 s in a clean
build at -O2, and 1.3 s instead of 5.6 s at -O0 (the first build, which
fills the store); what is left is rustc's front-end, the lowering of the
MIR, the hashing of the functions (SHA-256) and the link. The first build of a fresh store already reuses
0.5 to 1 % of the functions (the instances of the standard library two
crates both make). The store holds 81 MiB (dev) and 120 MiB (release) for
this workspace: an entry of the optimizer for each function and pass, one of
code for each function, and the bundle of each crate.

Limits: at -O0 an edit compiled 10 functions instead of 1: rustc's partition
of the crate into codegen units decides whether some instances of generic
functions are internal or exported, and an edit that moves them changes
their linkage, part of the key of their code; a line added moves the
`Location` of every panic below it in the file, and the functions that
panic there read other constants (with `-g`, the optimizer works again on
those below, whose lines are others, and their machine code is reused); the lowering of the MIR is done again for
every item of a crate that changed (it is the module the fingerprints are
taken of).

## The processor of x86-64

The code is for the baseline of x86-64 (SSE2) unless `-C target-cpu` or
`-C target-feature` say otherwise, as `ryvex cc` reads `-march=` then
`-mfma`, `-mavx2`...: the extensions RYVEX uses of the processor named
(`haswell`, `x86-64-v3`, `native`...), then those `-C target-feature` adds or
removes in its order (`+fma`, `-avx2`). With FMA, `mul_add` is one
`vfmadd231sd` (`mul_add_relaxed` too) instead of a call to `fma`; with AVX
the code is in the encodings of VEX. `cfg!(target_feature = "fma")` and the
others say the same. The other targets keep their baseline.
`tests/programs/fma_feature.rs` and `fma_cpu.rs` are built on an x86-64 host
with `-C target-feature=+fma` and `-C target-cpu=haswell` (the line `//@
x86_64:` of each).

## Tests

`tests/run.sh` builds the 35 programs of `tests/programs` with RYVEX and with
LLVM, runs both and compares their output and exit status
(`RYVEX_OPT_LEVEL=0|1|2`). They cover `no_std` code, formatting, `Vec`,
`String`, `HashMap` (its SSE2 code), `BTreeMap`, `Rc`/`RefCell`, trait objects,
closures and iterators, boxes of closures, 128-bit integers, `std::simd`, threads, atomics, channels,
thread-locals, async/await, FFI with libc (callbacks, variadic `printf`),
`std::fs`, `std::process`, panics and `#[repr(packed)]` structures. A program with a C file of the same
name is linked with it, compiled by clang (the first of `clang`, `clang-21`
to `clang-17` that knows the target) and skipped without one:
`variadic_structs` passes structures of floats, of doubles and of integers to
a variadic C function that reads them with `va_arg`. All 35 give the same
results as LLVM at each level, and the CI checks them at each push.

The programs are built with `-C panic=abort` unless `RYVEX_PANIC=unwind`,
which also builds the 7 programs of `tests/unwind`: panics caught with the
destructors run in order, nested `catch_unwind`, a panic through frames of
RYVEX and of the standard library (formatting, `sort_by`, `Once`, trait
objects), `resume_unwind`, threads whose `join` gives the panic, a panic in a
destructor during another and one out of an `extern "C"` function (both
abort), an uncaught panic (exit status 101). Standard error is compared too.
The 42 give the same results as LLVM at O0 and O2 on x86-64, AArch64,
RISC-V, LoongArch and PowerPC. One run of the script takes about 12 s with
`abort` and 20 s with `unwind` on the host (25 s under QEMU); the CI runs
both.

`RYVEX_TARGET` builds for another target and runs both builds under the
emulator of its architecture (qemu-user): `aarch64-unknown-linux-musl`,
`riscv64gc-unknown-linux-musl`, `loongarch64-unknown-linux-musl` or
`powerpc64le-unknown-linux-musl`. The 35 programs give the same results as
LLVM at O0 and O2 on the four.

`tests/libraries.sh` builds programs of several crates: thread-local statics
reached across them, trait objects, panics caught in one that begin in
another; on the host as shared libraries too, of Rust, of macros, and one
that a program loads. `tests/lto.sh` builds with the profiles that ask for
`lto`, and `tests/workers.sh` each program with a worker, whose object must be
the one made without.

`tests/itself.sh` builds the whole of RYVEX with this backend, more than 300,000
lines, and has the result compile the C programs of `crates/ryvex-c/tests/c`:
the objects must be those of the `ryvex` that LLVM compiled, byte for byte.
SQLite, zstd, Lua, zlib, bzip2 and LZ4 gave the same objects too; the RYVEX
compiled by RYVEX takes about 1.2 times as long as the one compiled by LLVM to
compile SQLite at -O2.

`tests/debug.sh` checks what `-C debuginfo` writes (`src/debug`): the DWARF
that rustc describes to LLVM, made by RYVEX alone. The backtrace of a panic is
the one of the program that LLVM compiles (functions, those inlined, files,
lines, columns) at each level of `-C debuginfo`, at O0 and O2, on the five
targets; the machine code is the one without it (but at O0 with the variables,
for which rustc asks for other code, of LLVM too); `llvm-dwarfdump --verify`
has nothing to say; gdb, on the host, stops at the lines and shows the
variables, the enums and their payloads, slices and trait objects. The store
and the workers work with it: what is told of a function is kept and sent
with its code. RYVEX itself, 300,000 lines, was built so at `-C debuginfo=2`
in the release profile, and debugged in gdb.

`tests/cache.sh` (`RYVEX_BACKEND`, `RYVEX_OPT_LEVEL`, `RYVEX_TARGET`,
`RYVEX_DEBUGINFO`) checks the store: it builds `tests/cache/edits.rs` with a `RYVEX_HOME` of its own
under `RYVEX_CACHE=ttl=10m`; the second build must reuse every function and
write the same executable as the first and as a build without the store;
after an edit of one function, only it and the functions it can be inlined
into are compiled (what `RYVEX_EXPLAIN=all` says), the executable is the one
of a build without the store and runs as the one of LLVM; with every entry
of the store damaged, nothing is reused, the executable is still the same,
and the next build reuses everything again; without `RYVEX_CACHE` nothing is
kept. Its 15 checks pass at O0, O1 and O2 on x86-64, and at O0 and O2 on
the four other targets under QEMU.

`tests/abi.sh` (`RYVEX_BACKEND`, `RYVEX_OPT_LEVEL`, `RYVEX_TARGET`) checks the
calling conventions across crates: it builds a library and a program that
calls it, each with LLVM and with RYVEX, and the four combinations must print
the same 1,580 lines (1,930 on x86-64, with `extern "win64"` for 25 types), so that RYVEX calls LLVM and LLVM calls RYVEX (directly
and through function pointers the other crate passes). Beyond a few
functions written by hand, a matrix gives 55 types (structures of 1 to 48
bytes of integers, of `f32`, of `f64` and of both, aligned to 16 bytes or
not, `i128`, `u128` and tuples holding them) the same functions in the C and
the Rust conventions: the value after 0 to 8 integers, after 7 floats, after
every argument register is taken, among scalars of both classes, as a
result, and a function that calls back the same ones compiled by the other
backend. The four combinations pass at O0 and O2 on the five targets.

`tests/kernel.sh` checks the code for `x86_64-unknown-none`: no register of
SSE, nothing below `rsp`, and the functions `extern "x86-interrupt"`, which it
calls as the processor does, in a program of the host, every register looked
at when it goes on. `ryvex-asm` writes their entries, as those of
`extern "riscv-interrupt-m"` and `extern "riscv-interrupt-s"`; one that would
use SSE is an error. `extern "win64"` and `extern "efiapi"` are those of
Windows, but for the `i128` results and the variable arguments, refused.

## Benchmarks

`bench/run.sh` times four programs (here the median of 5 runs, `RUNS=5`), on
the machine where the backend was written (x86-64, Linux); the outputs of
RYVEX and LLVM are the same.

| Program | Build | Compile (ms) | Run (ms) | RYVEX / LLVM |
| --- | --- | ---: | ---: | ---: |
| nbody (floats) | LLVM -O0 | 105 | 2 157 | |
| | RYVEX -O0 | 106 | 9 058 | |
| | LLVM -O2 | 141 | 315 | |
| | RYVEX -O2 | 111 | 510 | 1.6× |
| sieve (loops, memory) | LLVM -O0 | 109 | 4 419 | |
| | RYVEX -O0 | 90 | 14 360 | |
| | LLVM -O2 | 103 | 1 062 | |
| | RYVEX -O2 | 94 | 1 495 | 1.4× |
| sort (generics, `sort_unstable`) | LLVM -O0 | 147 | 4 244 | |
| | RYVEX -O0 | 175 | 13 881 | |
| | LLVM -O2 | 331 | 333 | |
| | RYVEX -O2 | 206 | 681 | 2.0× |
| words (`HashMap`, strings) | LLVM -O0 | 162 | 898 | |
| | RYVEX -O0 | 219 | 4 310 | |
| | LLVM -O2 | 311 | 119 | |
| | RYVEX -O2 | 219 | 411 | 3.5× |

Where RYVEX stands today: it compiles faster than LLVM at -O2 (up to 30 %),
and its code at -O2 runs 1.4 to 3.5 times slower than LLVM's (2 to 6 times
before scalar replacement of aggregates, the inlining of small `memcpy`, of
functions with several results, the folding of read-only constants and
spill costs weighted by loop depth in the register allocator). The
gap comes from what the backend does not do yet: `core::arch` SIMD runs lane
by lane, the references of Rust do not tell the optimizer that they do not
overlap, and nothing is inlined across crates that rustc does not inline
itself. The loops over integers and floats become vectors at -O2, unless
`-C no-vectorize-loops` says no.

Measured again on a shared machine of 4 cores, before and after division by
a constant through a multiplication, `lea`, immediates stored straight into
memory and constants computed again rather than spilled (the same day, the
three builds of each program run in turn, medians of 11 runs): at -O2,
nbody runs 1.04 times as long as LLVM's code (1.16 before), sort 1.9 (2.0),
words 3.1 (3.15), and sieve 1.45 (1.32). The sieve is slower although its
inner loop is the same instructions: the comparison and the branch at the
head of its outer loop now cross a boundary of 32 bytes, which this Intel
processor pays for on each turn. Since then RYVEX aligns the head of each
loop to 16 bytes and keeps its jumps off the boundaries of 32 bytes, from
-O1 on (`RYVEX_ALIGN=none|loops|branches|loops,branches` chooses otherwise):
measured in CPU time, the builds run in turn 21 times on the same machine,
the median sieve went from 1.39 to 1.31 times LLVM's time with the loops
aligned, and to 1.27 with the jumps too (two series: 1 431 to 1 348 and
1 306 ms, 1 395 to 1 321 and 1 277 ms, quartiles within 1.5 %), while
nbody, sort and words did not change beyond the noise. Then RYVEX wrote
its jumps with one byte of displacement where they reach (at every level)
and put the cold blocks, those that only lead to a trap such as a failed
bounds check, after the rest of each function from -O1 on (`cold` in
the list of `RYVEX_ALIGN`): measured in
CPU time, the builds run in turn 41 times, two series, the median sieve
went from 1 271 and 1 268 ms (1.31 and 1.30 times LLVM's 970 and 974 ms)
to 1 211 and 1 211 ms with the short jumps, and to 1 186 and 1 197 ms
(1.22 and 1.23) with the cold blocks too; run by run, 4 % faster with the
short jumps (37 and 39 runs of 41 faster) and 2.3 % more with the cold
blocks (30 and 34 of 41). nbody, sort and words stay within the noise (the
medians of the ratios run by run between 0.98 and 1.01, their upper quartiles
at 1 or above). The code RYVEX writes for them is 0.3 to 3.4 KB
smaller (the cold blocks give back 32 to 304 bytes of that: the jumps to
them, at the end, are long). At -O0, where the constants of a long function were spilled
and reloaded, the code of RYVEX runs 1 to 40 % faster (sort 10.1 s instead of
13.4 to 17.4 s, words 2.4 to 2.5 s instead of 3.6 to 3.7 s, two runs of
`bench/run.sh` with `RUNS=7`).

The jumps are no longer kept off the boundaries of 32 bytes by default, as
LLVM leaves them (`RYVEX_ALIGN=loops,branches,cold` asks for it, the
functions then aligned to 32 bytes): the NOPs of that padding are inside
the blocks, and one fell before the jump back of the inner loop of the
sieve, run on every turn. The heads of loops stay aligned to 16 bytes, the
NOPs before the loop. Measured on a shared machine of 4 cores, loaded, the
four builds run in turn (medians of 11 runs, and of 21 for the sieve): the
sieve goes from 1 171 to 1 109 ms (1.12 to 1.06 times LLVM's 1 042 ms;
1 173 ms with the padding asked for, the functions aligned to 32 bytes),
nbody, sort and words within the noise. Counted by Callgrind, the sieve on 2
million run once executes 34.6 million instructions instead of 39.1 (LLVM
36.6), nbody, sort and words 1.2, 0.7 and 1.4 % fewer.

`RYVEX_TARGET` works as in `tests/run.sh`; the times are then those of the
emulator, where the O2 code of RYVEX runs 1.2 to 3.1 times slower than LLVM's
on AArch64.

## Not supported

An error stops the build: targets other than x86-64, AArch64, RISC-V 64,
LoongArch 64 and little-endian PowerPC 64 on Linux.

A warning is emitted and the construct traps if it is reached: inline and
global assembly on LoongArch and PowerPC, `asm!` that may unwind, with values
of 64 bytes or in `ah`, `bh`, `ch` and `dh`, unsized arguments, `f16`/`f128`,
SIMD vectors across `extern "C"` calls, definitions of variadic functions. On
PowerPC, after a structure of several `f32` with floats in the float
registers, an argument whose floats are partly in the last float registers and
partly not.

The targets other than the host's and the four static musl ones are not
tested. A PowerPC program must be linked with `--no-power10-stubs` to run on
processors before POWER10.
