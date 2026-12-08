# rustc_codegen_ryvex

A codegen backend for rustc that compiles Rust through RYVEX instead of LLVM:
the MIR of every function is lowered to the RYVEX IR, optimized by `ryvex-opt`
(`-C opt-level=0` → O0, `1`/`s`/`z` → O1, `2`/`3` → O2) and compiled by the
x86-64 backend of RYVEX. The standard library stays the one rustup ships
(compiled by LLVM); both sides call each other through the System V ABI.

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

## Tests

`tests/run.sh` builds the 21 programs of `tests/programs` with RYVEX and with
LLVM, runs both and compares their output and exit status
(`RYVEX_OPT_LEVEL=0|1|2`). They cover `no_std` code, formatting, `Vec`,
`String`, `HashMap` (its SSE2 code), `BTreeMap`, `Rc`/`RefCell`, trait objects,
closures and iterators, 128-bit integers, threads, atomics, channels,
thread-locals, async/await, FFI with libc (callbacks, variadic `printf`),
`std::fs`, `std::process` and panics. All 21 give the same results as LLVM at
each level, and the CI checks them at each push.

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

## Not supported

A warning is emitted and the construct traps if it is reached: unwinding
(build with `-C panic=abort`), inline and global assembly, C structures passed
by value on the stack, unsized arguments, floating-point arguments to C
variadic functions, `f16`/`f128`, SIMD vectors across `extern "C"` calls, and
targets other than x86-64.
