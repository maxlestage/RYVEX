<p align="center"><img src="public/img/logo.svg" width="260" alt="RYVEX"></p>

<p align="center"><strong>Native Rust Compiler Infrastructure</strong><br>
Beyond LLVM. Built in Rust.</p>

<p align="center">English · <a href="README.fr.md">Français</a> · <a href="README.es.md">Español</a></p>

---

This repository holds **RYVEX**, a compilation infrastructure written entirely in
Rust, designed to become a serious alternative to LLVM, and **its presentation
website**. The toolchain is Rust only, with no external dependency. The site is written
in **[Rythme](https://github.com/maxlestage/Rythme)**, served by
**[Facile](https://github.com/maxlestage/Facile)** and published on GitHub Pages:
**https://maxlestage.github.io/RYVEX/**.

## The toolchain

| Crate | What it is |
| --- | --- |
| `ryvex-ir` | the SSA intermediate representation: builder, text format (`.ry-ir`), verifier, reference interpreter, and the fingerprint of each function (RYVEX Build Predictor) |
| `ryvex-opt` | the optimizer: `-O1` (simplify_cfg, mem2reg, fold, dce), `-O2` (+ sccp, gvn, licm, unrolling, inlining, globaldce) |
| `ryvex-codegen` | what the backends share: register allocation, ELF objects and the static linker for Linux (with its binary optimizer, `linkopt`), Mach-O objects for macOS (`--target aarch64-macos`, `x86_64-macos`; executables linked by `ld64.lld`, not yet run on a Mac), COFF objects and PE32+ executables for Windows (`--target x86_64-windows`, `aarch64-windows`; RYVEX links them itself against `kernel32.dll`, and `bcrypt.dll` for random bytes, with unwind tables, packed `.pdata` or `.xdata` on ARM64; x86-64 runs under wine, ARM64 is read by `llvm-readobj` and linked by `lld-link`, its code run under QEMU on Linux; neither on a Windows machine yet), the runtime (`memcpy`, ...) |
| `ryvex-x64` | x86-64 backend (System V; the Windows x64 convention for `x86_64-windows`) |
| `ryvex-a64` | AArch64 backend (AAPCS64; Apple's changes for macOS, Microsoft's for `aarch64-windows`: x18 left to the system, every argument of a variadic function in x0-x7 and on the stack, frames over a page probed) |
| `ryvex-rv64` | RISC-V 64 backend (LP64D) |
| `ryvex-la64` | LoongArch64 backend (LP64D) |
| `ryvex-ppc64` | PowerPC64 backend (ELFv2, POWER8 instructions, no TOC), for both byte orders: `ppc64le` and the big-endian `ppc64` |
| `ryvex-mips64` | MIPS64 backend (n64, release 2), for both byte orders: `mips64el` and the big-endian `mips64` |
| `ryvex-s390x` | s390x backend (z/Architecture, z196 instructions; big-endian) |
| `ryvex-sparc64` | SPARC64 backend (SPARC V9, register windows; big-endian) |
| `ryvex-x86` | i686 backend, the first of 32 bits (`--target i686`: P6 with SSE2, the System V i386 convention, ELF32 objects and static executables): a `ptr` is 4 bytes in memory and computed modulo 2^32 (the interpreter and the optimizer follow the target's data layout), an `i64` is a pair of registers; checked against clang's objects under QEMU. Files of the RYVEX IR only for now: C, LLVM IR, WebAssembly, Java and Rust are refused for it |
| `ryvex-rv32` | RISC-V 32 backend, the second of 32 bits (`--target riscv32`: RV32IMAFD, the ILP32D convention, ELF32 objects with `Elf32_Rela` relocations and static executables): the encoders of `ryvex-rv64` with 32-bit registers, an `i64` in a pair of registers (its division and its conversions to and from the floats are functions of the IR added to the module, shared with i686 in `ryvex-codegen`), an `f64` moved to and from the integer registers through the frame (RV32 has no `fmv.d.x`); checked against clang's objects (`-mabi=ilp32d`) and by the random programs of `ryvex-fuzz` under `qemu-riscv32`. Files of the RYVEX IR only for now, as on i686; no unwinding, no Swift convention, no reuse of the code of each function |
| `ryvex-armv7` | ARMv7-A backend, the third of 32 bits (`--target armv7`: the A32 instructions with VFPv3-D16, the AAPCS-VFP convention of `armv7-unknown-linux-gnueabihf`, ELF32 objects with `Elf32_Rel` relocations and static executables): an `i64` in a pair of registers (its division and its conversions to and from the floats shared with i686 and RISC-V 32), the addresses of symbols built by `movw`/`movt`, the 32-bit division through `f64` (`sdiv` is optional on ARMv7-A), the branches checked to stay within ±32 MiB; checked against clang's objects (`-mfloat-abi=hard`, calls in both directions) and by the random programs of `ryvex-fuzz` under `qemu-arm`. Files of the RYVEX IR only for now, as on i686 and RISC-V 32; no Thumb, no unwinding, no Swift convention, no reuse of the code of each function |
| `ryvex-wasm` | WebAssembly backend (wasm32, multi-value) |
| `ryvex-jit` | compiles in memory and runs at once |
| `ryvex-sdk` | the stable entry point to all of the above, and plugins of optimization passes loaded at run time |
| `ryvex-plugin-example` | an example plugin (strength reduction by powers of two) |
| `ryvex-debug` | a debugger on the interpreter (`ryvex ir debug`), and DWARF information for gdb and LLDB (`ryvex ir build -g`): the lines on every Linux ELF target, the values of the IR on x86-64 |
| `ryvex-llvm` | imports textual LLVM IR (`.ll`) from clang, clang++, rustc or any LLVM front-end, for every target that has a backend (Linux on x86-64, AArch64, RISC-V, LoongArch64, PowerPC64 ELFv2 and MIPS64 in both byte orders, s390x and SPARC64; Windows on x86-64 and ARM64; macOS on Apple Silicon and x86-64), and from swiftc (`-emit-ir`) for x86-64 Linux: `ryvex ir build file.ll` builds for the target the triple names, a Windows program linked by RYVEX with `msvcrt.dll`, a macOS one by `ld64.lld`. C programs from clang run on every Linux architecture under QEMU and on Windows under wine, and call the objects of clang in both directions; Rust programs with `std` run on x86-64, AArch64, RISC-V, LoongArch64 and PowerPC64 LE. For macOS and Windows on ARM64 the programs are linked, never run (for Windows on ARM64 by RYVEX and by `lld-link`, with no undefined symbol): only their calling conventions are run, on Linux under QEMU, against the objects of clang. C++ exceptions and Rust panics unwind with the tables RYVEX writes (`.eh_frame`, `.gcc_except_table`): C++ programs with exceptions run on x86-64 Linux; on AArch64 and RISC-V the tables are checked by a Rust program that unwinds under QEMU, C++ is not run there yet |
| `ryvex-wasm-import` | compiles WebAssembly modules (`.wasm`) ahead of time through the RYVEX IR, with wasm's traps and bounds checks and the WASI calls of a command; Go programs built with `GOOS=wasip1 GOARCH=wasm` run as native executables: `ryvex ir build prog.wasm` |
| `ryvex-c` | RYVEX's own C17 front-end (preprocessor, parser, types, the C calling conventions of x86-64, AArch64, RISC-V, LoongArch64, PowerPC64 ELFv2 and MIPS n64 in both byte orders, s390x and SPARC64 V9), working with the system's glibc headers on Linux: `ryvex cc file.c`, `--target s390x` (the last seven are checked against clang under QEMU, clang 18 for SPARC64; `long double` is the 64-bit `double` there, and a program that uses the C library needs the one of the target to link). For Windows on x64 and ARM64 (LLP64, Microsoft's layout and conventions, executables linked by RYVEX against `msvcrt.dll`; on ARM64 the convention is checked against clang under QEMU) and for macOS on arm64 and x86-64 (Apple's conventions, Mach-O, linked by `ld64.lld`): `--target x86_64-windows`, `--target aarch64-windows`, `--target aarch64-macos`, with RYVEX's own headers of the C17 standard library for both systems (no SDK needed; `--sysroot` gives others) |
| `ryvex-jvm` | Java bytecode compiled ahead of time: class files and jar archives from javac (Java 25 and earlier) become native programs with no JVM, on every target: `ryvex ir build Main.class`. Objects, interfaces, lambdas, records, exceptions, a `java.lang` library written as IR and a garbage collector. The collections and the sorts of `java.util`, `String.format` and `printf`, regular expressions, sequential streams, `StrictMath`, `java.util.Random`, the atomic and concurrent classes in the one thread, `ThreadLocal` and `Double.parseDouble` are compiled on demand from the JDK of the user (21 or 25); `String.getBytes` knows UTF-8, ISO-8859-1, US-ASCII and UTF-16, formats the constants of `Locale`; programs in Kotlin run with `--classpath kotlin-stdlib.jar`. Refused with a message: starting a thread, reflection, weak references, parallel streams, other charsets, and `Math.sin`, `exp`, `log`, `pow` (machine code in `java`, whose last bit `StrictMath` does not always give) |
| `rustc_codegen_ryvex` | a rustc backend: Rust compiled by RYVEX instead of LLVM (nightly; x86-64, and AArch64, RISC-V, LoongArch and PowerPC on musl, run under QEMU; panics unwind on all five; see its [README](rustc_codegen_ryvex/README.md)) |
| `ryvex-cache` | targets and caches that destroy themselves: ephemeral by default, for one terminal session or a lifetime of 7 days at most, within a budget, swept by every command; its content-addressed store keeps the work of `ryvex ir build` function by function (RYVEX Cache Intelligence) |
| `ryvex-cli` | the `ryvex` command |
| `ryvex-fuzz` | differential testing: random programs from a seed (integers of every width, floats, memory, loops, calls with arguments on the stack), run by the interpreter, after the optimizer at O1 and O2, and compiled by every Linux backend, natively or under QEMU, and to WebAssembly, run by Node.js; a program that differs is reduced and printed with its seed (`RYVEX_FUZZ_SEEDS=5000 cargo test -p ryvex-fuzz` for a long run). Against LLVM too: random C programs, defined by construction, built by clang and by RYVEX for the same target must print the same (`ryvex fuzz --against llvm`) |

```sh
cargo run -p ryvex-cli -- ir run   crates/ryvex-ir/tests/sample.ry-ir     # the interpreter
cargo run -p ryvex-cli -- ir opt   crates/ryvex-ir/tests/sample.ry-ir     # the module at -O2
cargo run -p ryvex-cli -- ir build crates/ryvex-ir/tests/sample.ry-ir --target aarch64
cargo run -p ryvex-cli -- ir jit   crates/ryvex-ir/tests/sample.ry-ir
cargo run -p ryvex-cli -- ir jit --watch FILE.ry-ir                       # edit FILE while it runs: hot reload
cargo run -p ryvex-cli -- ir build crates/ryvex-ir/tests/sample.ry-ir --cache session --explain
cargo run -p ryvex-cli -- ir predict crates/ryvex-ir/tests/sample.ry-ir # what a build would compile again
cargo run -p ryvex-cli -- ir bench bench/loop.ry-ir                       # interpreter, native, JIT
cargo run -p ryvex-cli -- ir tune  bench/loop.ry-ir --budget 10           # search the fastest pipeline
cargo run -p ryvex-cli -- build    # any Cargo project, in a target destroyed at the end
```

Every backend is tested against the interpreter: x86-64 natively, AArch64, RISC-V,
LoongArch64, PowerPC64 (both byte orders), MIPS64, s390x, SPARC64, i686, RISC-V 32 and ARMv7 under QEMU, WebAssembly in Node. Every build of `ryvex` runs in a target directory that
destroys itself at the end, and Cargo's downloads are removed afterwards.

| Phase | State |
| --- | --- |
| 1. Foundation: IR, CLI, tests | done |
| 2. First compiler: x86-64, native executables | done |
| 3. Optimizer | done |
| 4. Multi-platform: ARM64, RISC-V, WebAssembly | done |
| 5. Ecosystem: JIT, linker, language server, SDK, plugins, debugger | done |
| 6. LLVM alternative: rustc backend on x86-64, AArch64, RISC-V, LoongArch64 and PowerPC64 LE with panics that unwind, the C, LLVM IR, Java, Kotlin and wasm front-ends, benchmarks against LLVM, differential testing, releases, the 32-bit targets i686, RISC-V 32 and ARMv7 (done); the speed of the generated code against LLVM, runs on real Windows and macOS machines | in progress |

## After phase 6: RYVEX 2.0

The foundations are not rebuilt: RYVEX 2.0 starts from this repository as it is. It
strengthens the alternative to LLVM (stability, speed of the generated code,
compatibility with toolchains) and adds tools that a representation of its own makes
possible. Nine axes are delivered in a first form, Build Predictor, Cache
Intelligence, ABI Inspector, Auto-Tuning, Differential Testing, Binary Optimizer, Hot Reload, Distributed Compilation and Universal Debugger; the others are goals, not features delivered yet. The second column says
what exists today, the third what remains to do.

| Axis | Starting point in the repository | Goal |
| --- | --- | --- |
| RYVEX Cache Intelligence | **done for `ryvex ir build`**: the content-addressed store of `ryvex-cache` keeps the work of the optimizer and the machine code of each function, keyed by exactly what that work reads, and serves every project of the same session. Ephemeral by default (nothing kept, nothing reused); `RYVEX_CACHE=session` lives until the terminal session ends, `ttl=2h` after the last use, never more than 7 days, within a budget, swept by every command; `ryvex clean` destroys it | the same cache for the builds of Cargo (`ryvex build`), `ryvex cc` and the rustc backend; a cache shared between machines |
| RYVEX Binary Optimizer | **done for the static executables RYVEX links (Linux, the 10 64-bit architectures, i686, RISC-V 32 and ARMv7)**: the linker gets every function and data object with its relocations, so before it lays out the executable it can leave out what the entry does not reach (`--gc-sections`), fold the functions whose bytes and relocations are the same, those whose address is taken (named by data or by code other than a call) kept apart since a program may compare them (`--icf`, the safe kind, classes refined until two identical recursive functions fold), and order the functions by the static call graph (`--order callgraph`), by a profile (`--order profile`: the program run in the interpreter first; or `--order-file`, lines of `COUNT NAME` or of names, as lld's `--symbol-ordering-file`). `--link-opt` does the three, on `ryvex ir build`, `ryvex cc` and `ryvex ir bench`, also written `-Wl,--gc-sections,--icf=safe`; without them the executable is the same, byte for byte. `--emit-relocs` keeps the code and relocations in the executable (section `.ryvex.link`, not loaded), and `ryvex link-opt IN -o OUT` optimizes it after the link, byte for byte as the build with the options. The executables of RYVEX have no unwinding tables, and `-g` writes its DWARF lines from the symbols once linked (with `-g`, nothing is folded). Run here, each program linked plain, with `--link-opt`, with the order of a profile and in a random order, all printing the same and exiting the same: 300 random C programs of `ryvex fuzz` (as written, and with their functions exported) at `-O0` and `-O2` natively on x86-64 and under QEMU on AArch64 and RISC-V 64 (3 600 programs), 60 more on LoongArch64, POWER (both byte orders), MIPS64 (both), s390x and SPARC64 (1 680), 60 random programs of the IR on those 10 and i686 (1 320), and the C programs of the repository that need no C library. Measured: the random C programs as written lose 8 % of their size (exported functions inlined or never called), 25 to 30 % with every function exported; the C tests of the repository and the Java and Go (WebAssembly) programs tried lose nothing (their front-ends and the optimizer of the IR already removed what is dead, and their tables of methods take the address of every function); no identical functions were found in them; run time unchanged beyond the noise on x86-64 (`bench/loop.ry-ir` 177.0 then 177.6 ms, median of 21 interleaved runs; the sieve, the matrix product and the sorts of the C tests within 0.01 ms, with the order of the call graph or of a profile): these programs fit in the caches whatever the order. Also checked: 40 random programs of the IR whose functions are each written twice and called through both, on the 11 targets (880 programs, 561 functions folded) | objects not made by RYVEX (clang's, with one section per function) in the static link; programs linked by the system C compiler (libc, C++, Rust), whose unwinding tables would have to follow the functions: refused; Windows and macOS; shorter branches (rel8), which change the size of the code |
| RYVEX Universal Debugger | **lines, values and call frames for the Linux executables of the 13 ELF targets, checked in a debugger on 9 of them**: `ryvex ir debug` debugs on the interpreter; `ryvex ir build -g` writes DWARF (`.debug_info`, `.debug_line`, `.debug_loclists`, `.debug_frame`, in the class and byte order of the executable) for x86-64, AArch64, RISC-V 64, LoongArch64, POWER and MIPS64 in both byte orders, s390x, SPARC64, i686, RISC-V 32 and ARMv7. The backends give the map of their code themselves (`ryvex_codegen::srcmap`: the instruction selection marks where the code of each instruction of the IR starts, the register allocator moves the marks with its reloads and spills, the assembler turns them into offsets), so each instruction has its own address. Each backend also gives the virtual register of each value of the IR: a value is a variable named as in the text (`v7`), in its register (the DWARF numbers of the psABI of each target) or its spill slot from the frame pointer or the stack pointer, over the code where it is there; an `i64` of the 32-bit targets in two pieces. And each backend tells how its functions make their frames: the call frame information reuses the rules of `.eh_frame` where the backend has them (x86-64, AArch64, RISC-V 64, LoongArch64, POWER) and describes the prologue and the epilogues of the others (s390x and its save area, MIPS64, SPARC64 and its register windows, i686 without a frame pointer, RISC-V 32, ARMv7 and its `d` registers). With `-O1`/`-O2`, the functions the optimizer changed get approximate lines (their `fn` line, then each call on the line of a call of the text) and no values. Run here, on each of the 13 targets: every relocation of a call or of an address in the sample program falls on the line of the instruction that names it, by the table of RYVEX and by `llvm-addr2line`; `llvm-dwarfdump --verify` and `--debug-frame` read the sections without a complaint, at `-O0` and at `-O2`, and `readelf` at `-O0`; the program runs the same with them (natively or under QEMU). gdb on x86-64 and i686 (natively) and LLDB through the stub of QEMU (`qemu-aarch64 -g PORT`) on AArch64, RISC-V 64, POWER (both byte orders), s390x, i686, RISC-V 32 and ARMv7 stop on the lines, step, show the backtrace of a recursive function through each of its calls down to `main`, each frame on the line of its call, and print the values: integers of every size, in registers and in spill slots, `f64` and `f32` on x86, AArch64 and ARMv7, `f64` on POWER and s390x | a debugger run on LoongArch64, MIPS64 and SPARC64 (LLDB does not debug them here, gdb here is x86 only): only their tables are checked; floats not described: `f32` on POWER and in the registers of s390x, every float on MIPS64 and SPARC64; the floats of RISC-V are described but LLDB gives no DWARF number to the float registers QEMU shows, so no debugger prints them; LLDB computes expressions on the values wrongly on big-endian targets (`frame variable` and `print v7` are right); the values of optimized code, and its lines beyond the calls; Windows, macOS and WebAssembly; the interpreter and the native code behind one command |
| RYVEX Distributed Compilation | **done in a first form for `ryvex ir build` on the 64-bit ELF targets, tried on 127.0.0.1 only**: `ryvex worker --listen ADDR` compiles for `ryvex ir build FILE --workers ADDR,... [--jobs N]` (N more workers in threads of the build). The module is read and optimized where the build runs (the inlining of `-O2` sees the whole module); the machine code of its functions goes to the workers in batches balanced by size. A batch is self-contained: the binary form of its functions, with the signatures of the functions and the sizes of the data they name, and a fingerprint of the version, the executable, the target and the level, which a worker refuses when it is not its own. The code comes back with its relocations in the form of the incremental cache, under its key, and is used only under the key the build computes itself: the output is the same, byte for byte, as a local build (x86-64, AArch64 and RISC-V, `-O0` and `-O2`, run natively or under QEMU). What the cache holds is not sent; what a worker does not return (unreachable, dead in the middle of its answer, garbage, too slow) is compiled locally. TCP frames with a magic, a version and a length (256 MiB at most), a deadline on every read; a damaged frame is an error, never a panic (random damage to requests found two panics of the verifier, fixed). On 1 337 functions (300 random programs) on a shared 4-core machine: no measurable gain with 2 or 3 local workers (x86-64 `-O0`: 1.8 to 2.0 s alone, 1.6 to 2.1 s with workers, within the noise); code generation is about half of the build at `-O0` and a fifth at `-O2`, and the rest (reading, optimizer, link) stays serial | separate machines (only 127.0.0.1 has been tried); the reading and the optimizer in parallel too; workers that keep a cache; authentication and encryption between machines |
| RYVEX Build Predictor | **done for `ryvex ir build`**: a fingerprint per function (its code in a canonical form, the callees that can be inlined into it, the data it reads, the target, the level, the version); `ryvex ir predict` and `ryvex ir build --explain` say which functions are compiled again and why. The ELF backends (x86-64, AArch64, RISC-V, LoongArch64, PowerPC64, MIPS64, s390x, SPARC64) reuse the machine code of the others: the executable is the same, byte for byte, as a clean build (run natively on x86-64, under QEMU on AArch64 and RISC-V). On a module of 1 337 functions, a build after one edit takes 1.2 s instead of 2.4 s, most of it reading the text | the machine code of each function for Windows, macOS and WebAssembly (whole modules there); not reading again the text of unchanged functions; a prediction exact at `-O2` too (the inliner decides on the optimized module) |
| RYVEX Auto-Tuning | **done for the Linux targets**: `ryvex ir tune FILE` searches pipelines of passes on the program itself, from `-O1` and `-O2` then by mutations (a pass dropped, inserted, moved, repeated or replaced, rounds changed), deterministic for a seed, within `--budget N` programs or `--time S`. Each is compiled for the target and run, natively or under QEMU (times then relative); a pipeline whose output or status differs from the interpreter's is rejected and written as a reduced reproduction (a bug finder). The others are timed (median of `--runs`, noise); the winner is timed again against `-O2`, runs interleaved, and kept only beyond the noise; `--size` aims at the smallest code. `ryvex ir build --passes` and `ryvex ir opt --passes` reuse the file it writes. On three programs on x86-64 (`bench/loop.ry-ir`, a sieve and a matrix product from clang `-O0`), no pipeline beat `-O2` beyond the noise: the gain measured is 0 % | one pipeline per function instead of one per module; programs that read input or are linked with libc; Windows, macOS and WebAssembly; a quieter measure (performance counters) for gains smaller than the noise of a loaded machine |
| RYVEX ABI Inspector | done: `ryvex abi FILE.c FUNC` gives, for each argument and the result, the C type, size, alignment and place (registers by name, offsets on the stack, by reference, sret, split), the variable arguments included, on the 14 64-bit targets of `ryvex-c`, one or all at once (`--all-targets`); `--check` builds a caller and a callee with RYVEX and clang, mixes them and runs them on the 10 Linux targets (natively or under QEMU) and on Windows x86-64 (under Wine); macOS and Windows on ARM64 are only compared (the lowering of clang) and linked, never run; the two differences with the C convention it found on AArch64 Linux are fixed in `ryvex-c` (packed structures of up to 16 bytes in integer registers, a homogeneous aggregate on the stack with its own bytes, 3 or 4 floats returned in registers) and run against clang under QEMU | run on real macOS and Windows on ARM64 machines; `__int128` and the 128-bit `long double` |
| RYVEX Differential Testing | **done against LLVM for Linux, in continuous integration**: `ryvex fuzz --against llvm` generates random C programs from a seed, defined by construction (no signed overflow; division, shifts and conversions of floats guarded; nothing read before it is written), and builds each with clang `-O0` and `-O2` (the references) and with RYVEX at `-O0` and `-O2`, through `ryvex cc` and through clang's LLVM IR imported by `ryvex-llvm`; the programs run natively on x86-64 and under QEMU for the other Linux targets, and must print the same checksums. What they print does not depend on the target, so clang `-fsanitize=undefined` on x86-64 is a reference too: when the references disagree, the generator or LLVM is reported, not RYVEX. A program RYVEX builds wrong is reduced, the interpreter of RYVEX says which part is wrong (front-end or import, optimizer, backend), and the C file and the reduced module are written. CI runs seeds 0..400, then 150 that change with each run, on x86-64 and AArch64, and uploads the reproductions when one differs. Run here: 600 seeds on x86-64 and AArch64, 160 seeds under QEMU on RISC-V 64, LoongArch64, POWER (both byte orders), MIPS64 (both byte orders) and s390x, and 48 on SPARC64, each with `ryvex cc` and the import at `-O0` and `-O2`; it found one bug of `ryvex-c`, fixed: a bit-field of `unsigned int` narrower than `int` was not promoted to `int` (`-1 < s.f` was false). On SPARC64 only clang 18 compiles here, and its `-O0` divides wrong (`1 / -1` gives 0 in 32 bits): the references catch it, in 6 of the 48 programs, and RYVEX is not blamed | the random programs of the IR written as LLVM IR for `llc`, so that the same module goes through both code generators; more of C (unions, strings, variable arguments, structures passed by value, recursion); the other QEMU targets in CI; Windows, macOS and WebAssembly |
| RYVEX Hot Reload | **done on x86-64 Linux, for the RYVEX IR, C and LLVM IR**: `ryvex ir jit --watch FILE` runs `@main` in the JIT and polls FILE (its time and size, then its bytes; `--poll MS`); when it changes, the fingerprints of the Build Predictor say which functions changed and why (`@step changed: its own code changed`), only those are compiled, in new memory, and they are swapped in while the program runs. Every call between the functions of the module goes through a table of addresses (stubs of 8 bytes, `jmp [rip + ...]`; `addr @f` and the data that point to a function name the stub too), whose entries are replaced with one atomic store each: a function changes at its next call, a frame already running finishes in the code it started with, and old code stays mapped. Globals and the heap keep their addresses and their values: a writable global whose initial value changed keeps its running value; one whose size, alignment or writability changed is refused, or given new memory and its new initial value with `--reinit`; read-only data that changed moves to new memory with the data that point to it, and the functions that read it are compiled again. A function whose signature changed gets a new slot and its callers are compiled again, while the frames of the old callers keep calling the old version; refused when its address is taken. Each function is optimized alone (`-O2` without inlining), so that a change stays in the functions it is made in. For embedders, `ryvex_jit::HotJit`: load a module, reload it, get a report (or the reason of a refusal, after which nothing changed). C goes through `ryvex-c`, and the functions of the C library are found with `dlsym`. Run here: the tests of `ryvex-jit` swap `@step` in a loop that runs in the JIT, at a given iteration (from a callback of the loop), and check its counter in a global and its word of the heap, the refusals of a changed layout and of a new signature whose address is taken, the new slot of a new signature, and read-only data moved; the test of the CLI edits a file under a running program; by hand, a program of the IR and a C program (`printf`, `calloc`), and the LLVM IR clang writes for it, edited while they run. Measured (release build), from the change seen to the swap: 0.6 ms for one function of a program of the IR of 3 functions, 10 ms for the C program (its headers read again), 28 to 51 ms for one function among 1 003 (the whole text read, verified and fingerprinted again) | reading again only what changed; other architectures (the JIT is x86-64 only) and systems; the data of the C library (`stdout`, `errno`: too far for 32-bit addresses); watching the headers a C file includes; WebAssembly and Java, read the same way but not tried; unwinding through JIT code; changing a frame that runs (on-stack replacement); the programs of several threads, reloaded each at a safe point |
| RYVEX Universal Toolchain | `ryvex cc`, `ryvex build`, `ryvex ir lsp` | simple installation, and integration in editors, IDEs and build systems |

## The site

- **Three languages**: English, French and Spanish (`/en/`, `/fr/`, `/es/`); the root
  sends each visitor to the language of their browser.
- **Mobile first**, without any horizontal scroll from 320 px up.
- **2D animations** in CSS only (scroll-driven where the browser allows it), and none
  for those who ask their system for less motion.
- **Two interactive islands** written in Rythme and run in the browser: the optimizer
  that shows a function going through the passes, and the `ryvex` terminal.
- **An installable app (PWA)** that works offline, in each language.
- **A complete footer**: project, ecosystem, targets, family, resources, legal,
  languages.
- No cookie, no tracker, no advertising.

## Layout

```
app.ry            the application: routes, redirection by language, sitemap, PWA
accueil.ry        the home page, section by section
mise_en_page.ry   the document, header, mobile menu and footer
pages.ry          legal notice, privacy, offline and 404 pages
textes.ry         every text, in English, French and Spanish
icones.ry         the inline SVG icons and the RYVEX wordmark
client/           the islands run in the browser (passes.ry, terminal.ry)
tests/            the tests of the site (facile test)
public/           site.css, logo, favicon, Open Graph image, PWA icons
app.json          the former Heroku app (RYFORGE buildpack), no longer deployed
crates/           the RYVEX toolchain, in Rust (see above)
bench/            programs for `ryvex ir bench` and `ryvex ir tune`
scripts/pages.sh  the static copy of the site for GitHub Pages
.github/workflows/pages.yml   the site published on GitHub Pages
.github/workflows/ci.yml   check, tests, auto-merge into master, cache cleanup
```

## Run it

```sh
facile dev        # http://localhost:3000, with live reload
facile check .    # every route, page and island
facile test .     # the tests, in memory
```

## Publish

At each push to `master`, the Pages workflow installs the latest Facile (verified
against its `SHA256SUMS`), serves the site, copies every page and file with
`scripts/pages.sh` (addresses moved under `/RYVEX/`), and publishes the copy on
GitHub Pages. The caches are cleared afterwards.

## Continuous integration

Every push is checked: the site (`facile check`, `facile test`) and the toolchain with
the latest stable Rust (`cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`),
then merged into `master` automatically. Afterwards, every cache is cleared: the Rust
caches of the runner (cargo, rustup, `target`) and the GitHub Actions caches of the
repository.

## License

Proprietary: all rights reserved (see [LICENSE](LICENSE)). The source code can be
read here, but using, copying, modifying or distributing it requires the written
permission of the author.

---

© Maxime Nathan Lestage — RYVEX is part of the Rythme family, with Facile and RYFORGE.
