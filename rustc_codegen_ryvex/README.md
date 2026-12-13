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
- thread-locals live in `.tdata` and are reached with the local-exec model
  (`R_AARCH64_TLSLE_ADD_TPREL_*`, `R_RISCV_TPREL_*`, `R_LARCH_TLS_LE_*`,
  `R_PPC64_TPREL16_*`), which is right for executables;
- on LoongArch the hash tables of the standard library use LSX, which runs
  lane by lane like SSE2 and Advanced SIMD.

## Tests

`tests/run.sh` builds the 22 programs of `tests/programs` with RYVEX and with
LLVM, runs both and compares their output and exit status
(`RYVEX_OPT_LEVEL=0|1|2`). They cover `no_std` code, formatting, `Vec`,
`String`, `HashMap` (its SSE2 code), `BTreeMap`, `Rc`/`RefCell`, trait objects,
closures and iterators, 128-bit integers, threads, atomics, channels,
thread-locals, async/await, FFI with libc (callbacks, variadic `printf`),
`std::fs`, `std::process` and panics. A program with a C file of the same
name is linked with it, compiled by clang (the first of `clang`, `clang-21`
to `clang-17` that knows the target) and skipped without one:
`variadic_structs` passes structures of floats, of doubles and of integers to
a variadic C function that reads them with `va_arg`. All 22 give the same
results as LLVM at each level, and the CI checks them at each push.

The programs are built with `-C panic=abort` unless `RYVEX_PANIC=unwind`,
which also builds the 7 programs of `tests/unwind`: panics caught with the
destructors run in order, nested `catch_unwind`, a panic through frames of
RYVEX and of the standard library (formatting, `sort_by`, `Once`, trait
objects), `resume_unwind`, threads whose `join` gives the panic, a panic in a
destructor during another and one out of an `extern "C"` function (both
abort), an uncaught panic (exit status 101). Standard error is compared too.
The 29 give the same results as LLVM at O0 and O2 on x86-64, AArch64,
RISC-V, LoongArch and PowerPC. One run of the script takes about 12 s with
`abort` and 20 s with `unwind` on the host (25 s under QEMU); the CI runs
both.

`RYVEX_TARGET` builds for another target and runs both builds under the
emulator of its architecture (qemu-user): `aarch64-unknown-linux-musl`,
`riscv64gc-unknown-linux-musl`, `loongarch64-unknown-linux-musl` or
`powerpc64le-unknown-linux-musl`. The 22 programs give the same results as
LLVM at O0 and O2 on the four.

`tests/abi.sh` (`RYVEX_BACKEND`, `RYVEX_OPT_LEVEL`, `RYVEX_TARGET`) checks the
calling conventions across crates: it builds a library and a program that
calls it, each with LLVM and with RYVEX, and the four combinations must print
the same 1,580 lines, so that RYVEX calls LLVM and LLVM calls RYVEX (directly
and through function pointers the other crate passes). Beyond a few
functions written by hand, a matrix gives 55 types (structures of 1 to 48
bytes of integers, of `f32`, of `f64` and of both, aligned to 16 bytes or
not, `i128`, `u128` and tuples holding them) the same functions in the C and
the Rust conventions: the value after 0 to 8 integers, after 7 floats, after
every argument register is taken, among scalars of both classes, as a
result, and a function that calls back the same ones compiled by the other
backend. The four combinations pass at O0 and O2 on the five targets.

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
gap comes from what the optimizer does not do yet: no alias analysis (loads
stay in memory across blocks), no vectorization (`core::arch` SIMD runs lane
by lane), no inlining across crates.

Measured again on a shared machine of 4 cores, before and after division by
a constant through a multiplication, `lea`, immediates stored straight into
memory and constants computed again rather than spilled (the same day, the
three builds of each program run in turn, medians of 11 runs): at -O2,
nbody runs 1.04 times as long as LLVM's code (1.16 before), sort 1.9 (2.0),
words 3.1 (3.15), and sieve 1.45 (1.32). The sieve is slower although its
inner loop is the same instructions: the comparison and the branch at the
head of its outer loop now cross a boundary of 32 bytes, which this Intel
processor pays for on each turn, and RYVEX aligns neither loops nor
branches yet. At -O0, where the constants of a long function were spilled
and reloaded, the code of RYVEX runs 1 to 40 % faster (sort 10.1 s instead of
13.4 to 17.4 s, words 2.4 to 2.5 s instead of 3.6 to 3.7 s, two runs of
`bench/run.sh` with `RUNS=7`).

`RYVEX_TARGET` works as in `tests/run.sh`; the times are then those of the
emulator, where the O2 code of RYVEX runs 1.2 to 3.1 times slower than LLVM's
on AArch64.

## Not supported

An error stops the build: targets other than x86-64, AArch64, RISC-V 64,
LoongArch 64 and little-endian PowerPC 64 on Linux.

A warning is emitted and the construct traps if it is reached: inline and
global assembly, unsized arguments, `f16`/`f128`, SIMD vectors across
`extern "C"` calls, definitions of variadic functions. On PowerPC, after a
structure of several `f32` with floats in the float registers, an argument
whose floats are partly in the last float registers and partly not.

Without a warning: on the architectures other than x86-64, thread-locals use
the local-exec model, so shared libraries with thread-locals are out, and the
targets other than the four static musl ones are not tested.
A PowerPC program must be linked with `--no-power10-stubs` to run on
processors before POWER10.
