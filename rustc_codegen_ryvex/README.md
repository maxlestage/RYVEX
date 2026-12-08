# rustc_codegen_ryvex

A codegen backend for rustc that compiles Rust through RYVEX instead of LLVM:
the MIR of every function is lowered to the RYVEX IR, optimized by `ryvex-opt`
(`-C opt-level=0` → O0, `1`/`s`/`z` → O1, `2`/`3` → O2) and compiled by the
RYVEX backend of the target: x86-64, AArch64 or RISC-V 64, on Linux. The
standard library stays the one rustup ships (compiled by LLVM); both sides
call each other through the C and Rust calling conventions of the target
(System V, AAPCS64, LP64D).

It needs the nightly pinned in `rust-toolchain.toml`, with `rustc-dev`; it is
not a member of the stable workspace.

```sh
cd rustc_codegen_ryvex
cargo build --release
rustc +nightly-2026-12-08 -Zcodegen-backend=$PWD/target/release/librustc_codegen_ryvex.so \
    -C panic=abort --edition 2024 hello.rs
```

For a Cargo project, `ryvex compiler use ryvex` then `ryvex build`, or
`RUSTFLAGS="-Zcodegen-backend=... -C panic=abort" cargo +nightly-2026-12-08 build`.

## Other architectures

The backend follows the target of the session. The static musl targets are the
ones that are tested; `rust-lld`, which rustup ships, links them without a
cross toolchain:

```sh
rustup +nightly-2026-12-08 target add aarch64-unknown-linux-musl riscv64gc-unknown-linux-musl
rustc +nightly-2026-12-08 -Zcodegen-backend=$PWD/target/release/librustc_codegen_ryvex.so \
    -C panic=abort --edition 2024 --target aarch64-unknown-linux-musl -C linker=rust-lld hello.rs
rustc +nightly-2026-12-08 -Zcodegen-backend=$PWD/target/release/librustc_codegen_ryvex.so \
    -C panic=abort --edition 2024 --target riscv64gc-unknown-linux-musl -C linker=rust-lld \
    -C target-feature=+crt-static hello.rs
qemu-aarch64 ./hello
```

`riscv64gc-unknown-linux-musl` links dynamically by default and then asks the
linker for `-lgcc_s` and `-lc`, which rustup does not ship: `+crt-static` makes
it use the self-contained musl, as the AArch64 target does by default.

What differs from x86-64:
- arguments follow AAPCS64 (structures up to 16 bytes in registers, homogeneous
  float aggregates, larger ones by reference, the result address in `x8`,
  128-bit integers in an even pair of registers or 16-byte aligned on the
  stack) and LP64D (floats that overflow into integer registers, narrow
  integers extended by the caller, variable arguments in integer registers);
- atomic operations call the helpers of `ryvex_a64::helpers` and
  `ryvex_rv64::helpers` (`ldaxr`/`stlxr` loops; `amoswap`, `amoadd` and
  `lr`/`sc` loops, on the containing word for 1 and 2 bytes);
- thread-locals live in `.tdata` and are reached with the local-exec model
  (`R_AARCH64_TLSLE_ADD_TPREL_*`, `R_RISCV_TPREL_*`), which is right for
  executables.

## Tests

`tests/run.sh` builds the 21 programs of `tests/programs` with RYVEX and with
LLVM, runs both and compares their output and exit status
(`RYVEX_OPT_LEVEL=0|1|2`). They cover `no_std` code, formatting, `Vec`,
`String`, `HashMap` (its SSE2 code), `BTreeMap`, `Rc`/`RefCell`, trait objects,
closures and iterators, 128-bit integers, threads, atomics, channels,
thread-locals, async/await, FFI with libc (callbacks, variadic `printf`),
`std::fs`, `std::process` and panics. All 21 give the same results as LLVM at
each level, and the CI checks them at each push.

`RYVEX_TARGET=aarch64-unknown-linux-musl` or
`RYVEX_TARGET=riscv64gc-unknown-linux-musl` builds them for that target and
runs both builds under `qemu-aarch64` or `qemu-riscv64` (qemu-user): the 21
programs give the same results as LLVM at O0 and O2 on both.

`tests/abi.sh` (same variables) checks the calling conventions across crates:
it builds a library and a program that calls it, each with LLVM and with
RYVEX, and the four combinations must print the same lines. On x86-64 it
leaves out structures passed on the stack and 128-bit integers that do not
find two registers (see below).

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

`RYVEX_TARGET` works as in `tests/run.sh`; the times are then those of the
emulator, where the O2 code of RYVEX runs 1.2 to 3.1 times slower than LLVM's
on AArch64.

## Not supported

A warning is emitted and the construct traps if it is reached: unwinding
(build with `-C panic=abort`), inline and global assembly, unsized arguments,
`f16`/`f128`, SIMD vectors across `extern "C"` calls, definitions of variadic
functions, and targets other than x86-64, AArch64 and RISC-V 64 on Linux. On
x86-64, C structures passed by value on the stack; on AArch64, a structure of
several `f32` that falls on the stack (after eight float arguments).

Without a warning: on x86-64, a 128-bit integer argument that does not find
two free registers is split between the last register and the stack, where
the System V ABI puts it whole on the stack; on AArch64 and RISC-V,
thread-locals use the local-exec model, so shared libraries with thread-locals
are out, and the targets other than the two static musl ones are not tested.
