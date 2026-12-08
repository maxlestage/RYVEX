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

`bench/run.sh` times four programs (median of 3 runs), on the machine where
the backend was written (x86-64, Linux); the outputs of RYVEX and LLVM are the
same.

| Program | Build | Compile (ms) | Run (ms) |
| --- | --- | ---: | ---: |
| nbody (floats) | LLVM -O0 | 123 | 2 318 |
| | RYVEX -O0 | 99 | 9 593 |
| | LLVM -O2 | 142 | 428 |
| | RYVEX -O2 | 124 | 969 |
| sieve (loops, memory) | LLVM -O0 | 87 | 4 528 |
| | RYVEX -O0 | 71 | 13 894 |
| | LLVM -O2 | 109 | 1 076 |
| | RYVEX -O2 | 82 | 2 284 |
| sort (generics, `sort_unstable`) | LLVM -O0 | 117 | 3 833 |
| | RYVEX -O0 | 111 | 13 165 |
| | LLVM -O2 | 333 | 349 |
| | RYVEX -O2 | 196 | 1 819 |
| words (`HashMap`, strings) | LLVM -O0 | 131 | 925 |
| | RYVEX -O0 | 169 | 4 958 |
| | LLVM -O2 | 309 | 123 |
| | RYVEX -O2 | 197 | 768 |

Where RYVEX stands today: it compiles faster than LLVM at -O2 (up to 40 %),
and its code at -O2 runs 2 to 6 times slower than LLVM's. The gap comes from
what the optimizer does not do yet: no alias analysis (loads stay in memory
across blocks), no vectorization, no inlining across crates, values of Rust
places kept in stack slots that `mem2reg` cannot always promote.

## Not supported

A warning is emitted and the construct traps if it is reached: unwinding
(build with `-C panic=abort`), inline and global assembly, C structures passed
by value on the stack, unsized arguments, floating-point arguments to C
variadic functions, `f16`/`f128`, SIMD vectors across `extern "C"` calls, and
targets other than x86-64.
