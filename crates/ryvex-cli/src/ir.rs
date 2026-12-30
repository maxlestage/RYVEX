//! `ryvex ir`: RYVEX's own toolchain on files of the IR (`.ry-ir`), and on
//! LLVM IR (`.ll`) from clang, clang++, rustc or any other LLVM front-end,
//! on WebAssembly modules (`.wasm`) and on Java class files (`.class`,
//! `.jar`), compiled ahead of time: check, interpret, run in the JIT, compile
//! to executables and objects.

use crate::driver::Output;
use ryvex_codegen::pic::Model;
use ryvex_codegen::{Arch, Os, Target};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// The object of a module of LLVM IR with the debugging information of its
/// metadata.
fn with_metadata(
    module: &ryvex_ir::Module,
    info: &ryvex_llvm::debug::DebugInfo,
    target: Target,
    optimized: bool,
) -> Result<Vec<u8>, String> {
    let producer = format!("RYVEX ryvex ir {}", env!("CARGO_PKG_VERSION"));
    let compile = |m: &ryvex_ir::Module| crate::targets::compile_functions(m, target);
    ryvex_debug::metadata::object(module, info, target, optimized, &producer, &compile)
}

pub const HELP: &str = "\
ryvex ir: the RYVEX toolchain on files of the IR (.ry-ir)

FILE may also be textual LLVM IR (.ll), as written by clang -S -emit-llvm,
rustc --emit=llvm-ir or any LLVM front-end: RYVEX imports it and its own
optimizer and backends do the rest. A module is built for the target its
triple names, whose calling conventions it follows: Linux on every
architecture below but wasm32, which has no system of its own (ppc64 in the
ELFv2 convention, or in ELFv1,
linked by GNU ld, when its data layout says so; i686, riscv32 and
armv7 in System V i386, ILP32D and the hard-float EABI), Windows on
x86-64 and ARM64 (the triples of MSVC and of MinGW), macOS on both of
its architectures, and Android on aarch64, x86_64, riscv64, armv7
(armeabi-v7a, the floats of the calls in the integer registers) and i686
(aarch64-linux-android21: an executable of position for
/system/bin/linker64, /system/bin/linker on armv7 and i686, linked
against bionic by the ld.lld of the NDK that ANDROID_NDK_ROOT names;
thread-local variables are emulated below API level 29 and those of ELF
from it on, in the models clang chooses), and
FreeBSD on the same three (x86_64-unknown-freebsd15.1: the code of Linux in
objects marked for FreeBSD, an executable for /libexec/ld-elf.so.1 linked by
ld.lld with the base system that RYVEX_FREEBSD_SYSROOT names, whose C library
the requests of the IR to the system call, through __error() for their
errors). A Linux executable is linked with the system C compiler (cc), so it
can use libc; one from C++ with c++, for the C++ runtime; one from Swift
(swiftc -emit-ir, x86-64) with swiftc, for the Swift runtime. A Windows executable (.exe) is linked by RYVEX, the C
library imported from msvcrt.dll, and a macOS one by ld64.lld with
libSystem, as ryvex cc links them. Thread-local variables are those of the
system, in the models clang chooses, on Linux and FreeBSD,
Windows (_tls_index and .tls, which RYVEX gives the image) and macOS (the
descriptors of __thread_vars). Exceptions of C++ and panics of Rust
unwind in the code for Linux on x86-64, AArch64, RISC-V 64, LoongArch64,
PowerPC64, MIPS64, s390x, SPARC64, i686 and ARMv7, for macOS on x86-64
and arm64 (the tables of clang: __compact_unwind, __gcc_except_tab, with
the personality from libc++), and for Windows on x86-64 and ARM64 with
the triples of MinGW; they are refused elsewhere (Rust: -C panic=abort).
Those of x86_64-pc-windows-msvc (the exceptions of the Microsoft C++
library, the panics of Rust, __try) are compiled on x86-64, not on ARM64: a
program of C with __try is linked with msvcrt.dll, one of C++ or of Rust
is built with --object and linked with the libraries of its compiler (by
lld-link or link). The 80-bit long double of x86-64 and i686 is compiled for
Linux, and refused elsewhere, as is the 128-bit one of LLVM IR. Inline
assembly, that of asm! of Rust too, is encoded by the assembler of RYVEX for
x86-64, i686, AArch64 and RISC-V; what it does not know is refused, and so is any
but an empty statement (a barrier) for the other architectures, and that of
a module that does more than to say a symbol is global, weak, hidden or
protected.
A module for wasm32 (clang --target=wasm32, rustc --target
wasm32-unknown-unknown) becomes a complete .wasm that RYVEX writes itself,
without a linker: its memory, main and every function that is not hidden are
exported, what it does not define is imported from env or from the names of
its wasm-import-module attributes. For a WASI system (wasm32-wasip1), --object
writes the object that wasm-ld links with the C library; ryvex c++
--target=wasm32-wasi does both. Threads and the exceptions of WebAssembly
(-fwasm-exceptions) are refused there; a panic of Rust and an exception of
C++ stop the program, as with LLVM.
Labels as values (&&label, goto *p) are numbers and a switch; a module
that gives one to a function or reads the memory there is refused.
The atomic operations on 16 bytes, but on AArch64 and on x86-64 with -mcx16,
and those at an address that is not aligned are calls of libatomic, as with
clang: a program that has them is linked with -latomic by itself, and
refused, with what to install, where that library is not. The return
address and the frame of a function (__builtin_return_address(0)) are read,
those of its callers are refused, as are both on SPARC64 and Windows ARM64.
A Windows program that unwinds or uses the C++ library (and
any Windows program of LLVM IR with --mingw ROOT) is linked by RYVEX with
the run-time of a toolchain of MinGW-w64, statically, as
clang++ -static links it: crt2.o, crtbegin.o, the program, libstdc++ (GCC's
MinGW-w64: libgcc and libgcc_eh after libmingw32) or libc++ (LLVM's:
compiler-rt and libunwind), libmoldname, libmingwex, libmsvcrt, the import
libraries of advapi32, shell32, user32 and kernel32, crtend.o. The
toolchain is under the root --mingw names, else $RYVEX_CROSS_ROOT/usr, else
/usr: in ROOT/TRIPLE/lib or ROOT/lib (x86_64-w64-mingw32,
aarch64-w64-mingw32), GCC's files in ROOT/lib/gcc/TRIPLE/VERSION.
The functions that ask for the stack protector (ssp, sspstrong and sspreq,
which clang -fstack-protector, -fstack-protector-strong and
-fstack-protector-all write) get it as clang's backend chooses them, after
inlining, on Linux and Android for x86_64, i686, aarch64, riscv64 and armv7
(no effect elsewhere).

FILE may also be a WebAssembly module (.wasm): it is validated and compiled
ahead of time, with bounds checks and wasm traps, its start function, and
WASI preview 1 without a file system. A program built from it (Go with
GOOS=wasip1 GOARCH=wasm, Rust, C...) gets the arguments, the environment,
the standard input and the clocks of its process; run and jit give it none.
For Windows it has no arguments and no environment yet, and 1 GiB of memory
at most (4 GiB elsewhere).

FILE may also be a Java class file (.class, the one with `main`) or an
archive with a Main-Class (.jar), as written by javac, kotlinc or any compiler
for the JVM: the bytecode is compiled ahead of time, with a class library that
covers java.lang. What a program uses beyond it (the collections and the
sorting of java.util, String.format, regular expressions, streams,
StrictMath, java.util.Random, the atomic and concurrent classes, the executors,
ForkJoinPool and CompletableFuture, Double.parseDouble) is compiled from the
classes of the JDK of this machine, that of the javac of the PATH or else of JAVA_HOME, or the one --jdk DIR names: JDK 21
and 25, read from their jmods or else from lib/modules. Threads, and the pools behind parallel streams, run on
the Linux of x86-64, AArch64, RISC-V 64, LoongArch64, PowerPC64 (LE, and BE in
ELFv2), s390x, MIPS64 (both byte orders) and SPARC64.
What cannot be compiled (reflection, cleaners and finalizers, and Math.sin,
exp, log and pow, which java computes with machine code) is refused with the
method and the way the program reaches it. The classes next to a .class file
are read with it, and so are those of --classpath A.jar:B (archives and
directories, as for java). Objects are garbage collected, weak and soft
references cleared: --heap SIZE sets the memory those alive at one moment may
take (256m by default, 1g at most; k, m and g are accepted).

  ryvex ir check FILE            parse and verify; print a summary
  ryvex ir print FILE            print the module as RYVEX reads it
  ryvex ir opt FILE [-O1|-O2]    print the module optimized (-O2 by default)
               [--target ARCH]   for this architecture (its byte order, its pointers)
               [--pass NAME]...  or run only these passes, in this order
               [--passes FILE]   or run the pipelines of FILE (as ryvex ir tune writes it:
                                 one for the module, one per function named)
               [--plugin LIB]... load passes from a plugin (.so built with the RYVEX SDK);
                                 without --pass, they run after the optimizer
  ryvex ir run FILE [ARG...]     run `main` in the reference interpreter
               [--target ARCH]   with memory as this architecture has it (its byte order,
                                 4-byte pointers on i686, riscv32 and armv7)
               [--trace]         print each instruction executed and its value
  ryvex ir debug FILE            debug in the reference interpreter (breakpoints, step,
                                 print, backtrace, memory; `help` lists the commands)
  ryvex ir jit FILE              compile `main` in memory and run it (x86-64 hosts and
                                 AArch64 Linux)
               [--watch]         and, while it runs, compile again the functions of FILE
                                 that change and swap them in (hot reload, x86-64 and
                                 AArch64 Linux; FILE may also be C; ryvex ir run --watch
                                 is the same)
               [--poll MS]       how often FILE is looked at (100 ms by default)
               [--reinit]        give a changed global its new initial value instead of
                                 keeping its running value (and new memory if its size
                                 changed, which is refused otherwise)
  ryvex ir build FILE [OPTIONS]  compile to a static executable (or an object)
               [--compiler NAME] FILE.ll: by ryvex, or by llvm (the clang of this machine)
  ryvex ir predict FILE          which functions a build would compile again, and why
               [--target ARCH] [-O0|-O1|-O2] [--cache POLICY]
  ryvex ir bench FILE [--runs N] time the interpreter, the JIT and the native executable
                                 of this machine (Linux; the JIT on x86-64 and AArch64)
               [--link-opt...]   and the executable of the binary optimizer (below)
  ryvex ir tune FILE [OPTIONS]   search the pipeline of passes that makes FILE fastest
               [--target T] [--budget N|--time S] [--runs R] [--seed N] [--size] [-o OUT]
                                 (ryvex ir tune --help)
  ryvex ir lsp                   a language server for editors (stdin/stdout)

-O0, -O1, -O2 choose how hard the optimizer works: -O0 for run (the program as
written), -O2 for opt, jit, build and bench. With --watch, each function is
optimized alone (nothing is inlined), so that a change stays in the functions
it is made in. From -O1 on, build starts the loops of x86-64 code at multiples
of 16 bytes, as LLVM does, the padding before each loop, and puts the blocks
that only lead to a trap or to unwinding after the others; RYVEX_ALIGN=none,
or a list of loops, branches and cold separated by commas, chooses otherwise
(branches keeps the jumps off the boundaries of 32 bytes, for the JCC erratum
of Intel's Skylake to Comet Lake, with padding inside the blocks).

Hot reload: every call between the functions of the module goes through a
table of addresses. When FILE changes, the fingerprints of the Build Predictor
say which functions changed and why; only those are compiled, in new memory,
and their entries of the table are replaced, each in one store: a function
changes at its next call, and a frame already running finishes in the code it
started with (old code stays mapped). Globals keep their address and their
value; a global whose size, alignment or writability changed is refused
without --reinit. A function whose signature changed gets a new entry, for
its callers compiled again; refused when its address is taken.

The bytes of a value in memory are in the order of the target: s390x,
mips64, ppc64 and sparc64 are big-endian, every other target little-endian.
run, opt and build follow --target, and this host without it; jit and bench
are those of this host, debug that of x86-64. The memory of a WebAssembly module
stays little-endian: for a big-endian target its loads and stores reverse the
bytes.

Options of build:
  --compiler ryvex|llvm
                   who compiles FILE.ll; without it, RYVEX_COMPILER, then what ryvex
                   compiler use keeps for llvm-ir or for all, then ryvex. llvm is the
                   clang of this machine (else its llc; RYVEX_CLANG and RYVEX_LLC name
                   others), linked as RYVEX links the same module (that of
                   wasm32 by wasm-ld, or by the one RYVEX_WASM_LD names, where
                   RYVEX writes the module itself); it takes -O0 to -O2,
                   -o, --object, --target, -g (the debug information FILE.ll has),
                   --mingw, -shared, -pie, -fPIC..., and the other options, which only
                   RYVEX has, are refused. One is never replaced by the other: what
                   RYVEX refuses is an error. Files of the RYVEX IR, of WebAssembly and
                   of Java are not languages of LLVM: RYVEX alone builds them
  --target TARGET  an architecture: x86_64 (default on this host), aarch64, riscv64,
                   loongarch64, ppc64le, ppc64, mips64el, mips64, s390x, sparc64,
                   i686 (32-bit x86, ELF32), riscv32 (RV32IMAFD, ELF32), armv7 (ARMv7-A,
                   VFPv3-D16, hard float, ELF32): files of the RYVEX IR, and of LLVM IR,
                   linked for another architecture than this host's as ryvex cc links
                   (ld.lld or the GNU ld of the target, with the C library under
                   RYVEX_CROSS_ROOT) or written as objects (--object); wasm32;
                   or an architecture and a system:
                   aarch64-macos, x86_64-macos (Mach-O; executables are linked by
                   ld64.lld), x86_64-windows, aarch64-windows (COFF and PE32+),
                   x86_64-linux...; aarch64-linux-android21, x86_64-linux-android21
                   (Android at an API level: LLVM IR, linked with the NDK);
                   x86_64-unknown-freebsd15.1, aarch64-freebsd15, riscv64-freebsd15
                   (FreeBSD: linked by ld.lld with its base system);
                   ppc64-elfv1 (or powerpc64-linux-gnu, as clang reads it): big-endian
                   PowerPC64 in the ELFv1 of glibc, LLVM IR and objects (--object) only,
                   linked by GNU ld; ppc64 is ELFv2 (musl), which RYVEX links itself;
                   compiler triples such as arm64-apple-macosx14.0 are read too.
                   LLVM IR is built for the target of its triple; a big-endian
                   PowerPC64 module whose data layout has Fi64 (clang's
                   powerpc64-linux-gnu, even with -mabi=elfv2) is taken as ELFv1:
                   give --target ppc64 for ELFv2
  -o PATH          output file (default: the file name without extension)
  --passes FILE    optimize by the pipelines of FILE instead of -O1/-O2 (as ryvex ir
                   tune writes it: `rounds N`, `module-rounds N`, `passes NAME...` and
                   `finally NAME...`, the passes run once on each function at the end,
                   for the module, then `function NAME` and its own `rounds` and `passes`)
  --object         write a relocatable object for a system linker
  -fPIC, -fPIE, -fno-pic
                   Linux, objects (--object) and what the system links: code for a
                   shared library, for an executable of any position, or for a fixed
                   address (as ryvex cc --help says); without them, as LLVM IR says (its
                   flags \"PIC Level\" and \"PIE Level\", as clang -fPIC and -fPIE
                   write them), else for a fixed address (MIPS64: always of position)
  -shared, -pie, -no-pie
                   Linux: link a shared library, an executable of any position or one of
                   a fixed address with the system C compiler (-fPIC and -fPIE implied)
  --mingw ROOT     Windows: link with the toolchain of MinGW-w64 under ROOT (above)
  -march=CPU, -msse4.1, -msse4.2, -mavx, -mavx2, -mno-...
                   x86-64: the extensions the vectors of 16 bytes may use (as ryvex cc
                   --help says: x86-64, x86-64-v2, x86-64-v3, haswell..., native), in
                   every function; without them, those each function of LLVM IR allows
                   (\"target-cpu\" and \"target-features\", as clang -msse4.1, -march= or
                   the attribute target write them), else the baseline (SSE2). RISC-V:
                   -march=rv64g, rv32g: no instructions of 16 bits; without -march=, as
                   the functions of LLVM IR say, else with them
  -mstackrealign, -mno-stackrealign
                   i686: every function aligns the stack to 16 bytes itself (as ryvex cc
                   --help says), or not; without them, as LLVM IR asks (the attribute
                   \"stackrealign\" of one of its functions, as clang -mstackrealign
                   writes it). Accepted with no effect for the other targets
  -fno-omit-frame-pointer, -fomit-frame-pointer
                   x86-64 and RISC-V: rbp (s0) kept as the frame pointer of every
                   function, or not (as ryvex cc --help says); without them, as LLVM IR
                   asks (the attribute \"frame-pointer\"=\"all\" of one of its functions,
                   as clang writes it at -O0 on Linux), else not. AArch64: x29 kept in
                   the functions that call nothing too, or not. Accepted with no effect
                   for the other targets
  -mthumb, -marm   armv7: the code in Thumb-2 or in A32; without them, as LLVM IR
                   says (\"+thumb-mode\" in the \"target-features\" of its functions, or
                   a thumbv7 triple, as clang -mthumb writes them), else A32. Accepted
                   with no effect for the other targets
  -g               DWARF lines, values and call frames on every Linux ELF target
                   (implies -O0; with -O1/-O2, approximate lines where the optimizer
                   changed a function). For LLVM IR, what its front-end wrote with -g:
                   the lines and functions of the sources, the types, the variables
                   and the inlined calls, in objects, executables and shared
                   libraries
  --cache POLICY   what the build keeps for the next ones, instead of RYVEX_CACHE:
                   ephemeral (the default: nothing outlives the command), off, a
                   lifetime of 7d at most (ttl=2h, 30m) after the last use, or session
                   (until this terminal session ends; session=4h bounds it too)
  --explain        say which functions the build compiles again and why, then what
                   it really reused
  --workers ADDR,ADDR...
                   compile the machine code of the functions on workers (ryvex worker
                   --listen ADDR), the module optimized here; the output is the same,
                   byte for byte; what a worker does not return is compiled here
  --key FILE       the key the workers on other machines have too (ryvex worker
                   --new-key FILE makes one; else RYVEX_WORKER_KEY names its file): what
                   is said is encrypted, and never in clear. Without a key, workers on
                   this machine only, unless --trusted-network
  --jobs N         N threads read, verify and optimize the functions here (default:
                   RYVEX_JOBS, or the cores; the output is the same whatever N is);
                   and N workers in threads of this build compile them
  --worker-timeout S
                   how long a worker may take (120 s by default)
  --link-opt, --gc-sections, --icf, --order ORDER, --order-file FILE, -Wl,...
                   the binary optimizer of the static linker (below)

Incremental builds: with a lifetime, the store of RYVEX_HOME keeps the work of
the optimizer on each function and the machine code of each function (every
target: the ELF ones of 64 and 32 bits, macOS, Windows, and wasm32, whose
functions are kept apart from the indices of the module), keyed by the function
exactly as that work got it; the next build, of this project or of another,
reuses it, and its executable is the same, byte for byte, as a clean build.
A build sweeps what is past its time or over the budget (RYVEX_CACHE_MAX), once
a minute at most (ryvex cache sweep at once); nothing past its time is reused,
and nothing lives more than 7 days.
";

/// The heap of a Java program, when `--heap` gives one.
static JAVA_HEAP: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

/// The JDK `--jdk` names, and the class path `--classpath` gives.
static JAVA_JDK: std::sync::OnceLock<String> = std::sync::OnceLock::new();
static JAVA_CLASSPATH: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Removes `--heap SIZE`, `--jdk DIR` and `--classpath PATH` from the
/// arguments.
fn take_java_options(args: &mut Vec<String>) -> Result<(), String> {
    let mut take = |name: &str, example: &str| -> Result<Option<String>, String> {
        let Some(at) = args.iter().position(|a| a == name) else { return Ok(None) };
        if at + 1 >= args.len() {
            return Err(format!("{name} needs {example}"));
        }
        let value = args.remove(at + 1);
        args.remove(at);
        Ok(Some(value))
    };
    if let Some(dir) = take("--jdk", "the directory of a JDK")? {
        let _ = JAVA_JDK.set(dir);
    }
    if let Some(path) = take("--classpath", "archives and directories, such as lib.jar:classes")? {
        let _ = JAVA_CLASSPATH.set(path);
    }
    let Some(text) = take("--heap", "a size, such as 64m")? else { return Ok(()) };
    let (digits, unit) = match text.to_ascii_lowercase().as_bytes().last() {
        Some(b'k') => (&text[..text.len() - 1], 1u64 << 10),
        Some(b'm') => (&text[..text.len() - 1], 1 << 20),
        Some(b'g') => (&text[..text.len() - 1], 1 << 30),
        _ => (&text[..], 1),
    };
    let bytes = digits.parse::<u64>().ok().and_then(|n| n.checked_mul(unit));
    let bytes = bytes.ok_or(format!("--heap: {text} is not a size"))?;
    let _ = JAVA_HEAP.set(bytes);
    Ok(())
}

/// Whether a file holds Java bytecode.
fn is_java(path: &str) -> bool {
    path.ends_with(".class") || path.ends_with(".jar")
}

/// The class files under `dir` whose path is the name of their class, which
/// is how a class path holds them: `(name, bytes)`, sorted.
fn class_files(root: &Path, dir: &Path, found: &mut Vec<(String, Vec<u8>)>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            class_files(root, &path, found);
        } else if path.extension().is_some_and(|e| e == "class") {
            let name = path.strip_prefix(root).unwrap_or(&path).with_extension("");
            if let Ok(bytes) = std::fs::read(&path) {
                found.push((name.to_string_lossy().replace('\\', "/"), bytes));
            }
        }
    }
}

/// Reads a Java program: an archive with its `Main-Class`, or the class file
/// that has `main` with the classes of its class path, the directory its
/// package starts in.
fn read_java(path: &str, byte_order: ryvex_ir::ByteOrder) -> Result<ryvex_ir::Module, String> {
    let fail = |e: ryvex_jvm::Error| format!("{path}: {e}");
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let (classes, main) = if path.ends_with(".jar") {
        let jar = ryvex_jvm::read_jar(&bytes).map_err(fail)?;
        let main = jar.main_class.ok_or(format!("{path}: the manifest names no Main-Class"))?;
        let classes = jar.classes.iter().map(|(_, b)| ryvex_jvm::parse_class(b)).collect::<Result<Vec<_>, _>>();
        (classes.map_err(fail)?, main)
    } else {
        let main = ryvex_jvm::parse_class(&bytes).map_err(fail)?;
        // `pkg/sub/Main` is in `pkg/sub` of its class path.
        let file = std::fs::canonicalize(path).map_err(|e| format!("{path}: {e}"))?;
        let root = main.name.split('/').try_fold(file.as_path(), |d, _| d.parent());
        let mut files = vec![];
        if let Some(root) = root {
            class_files(root, root, &mut files);
        }
        let name = main.name.clone();
        let mut classes = vec![main];
        for (expected, bytes) in files {
            // A file that is not the class its path names is not of this
            // class path; neither is one that is not a class file.
            match ryvex_jvm::parse_class(&bytes) {
                Ok(c) if c.name == expected && c.name != name => classes.push(c),
                _ => {}
            }
        }
        (classes, name)
    };
    let mut classes = classes;
    if let Some(class_path) = JAVA_CLASSPATH.get() {
        // As for `java`: the first class of a name is the class.
        let mut names: std::collections::HashSet<String> = classes.iter().map(|c| c.name.clone()).collect();
        for part in class_path.split(':').filter(|p| !p.is_empty()) {
            let failed = |e: ryvex_jvm::Error| format!("{part}: {e}");
            let mut files = vec![];
            if Path::new(part).is_dir() {
                class_files(Path::new(part), Path::new(part), &mut files);
            } else {
                let bytes = std::fs::read(part).map_err(|e| format!("cannot read {part}: {e}"))?;
                files = ryvex_jvm::read_jar(&bytes).map_err(failed)?.classes;
            }
            for (name, bytes) in files {
                // What describes a module or a package is no class of a program.
                if name.ends_with("module-info") || name.ends_with("package-info") {
                    continue;
                }
                let class = ryvex_jvm::parse_class(&bytes).map_err(|e| format!("{part}: {name}: {e}"))?;
                if names.insert(class.name.clone()) {
                    classes.push(class);
                }
            }
        }
    }
    let mut options = ryvex_jvm::Options { byte_order, ..Default::default() };
    if let Some(&heap_bytes) = JAVA_HEAP.get() {
        options.heap_bytes = heap_bytes;
    }
    let jdk = match JAVA_JDK.get() {
        Some(dir) => {
            let jdk = ryvex_jvm::Jdk::new(dir);
            jdk.usable().map_err(|e| format!("--jdk {dir}: {e}"))?;
            Some(jdk)
        }
        None => ryvex_jvm::Jdk::find(),
    };
    let m = ryvex_jvm::import_with(&classes, &main, &options, jdk.as_ref()).map_err(|e| match jdk {
        Some(_) => fail(e),
        None => format!(
            "{path}: {e}\n  no JDK is found for what the class library lacks: \
             no javac is in the PATH, JAVA_HOME names none and there is no --jdk DIR"
        ),
    })?;
    ryvex_ir::verify::module_jobs(&m, ryvex_opt::jobs()).map_err(|e| format!("{path}: {e}"))?;
    Ok(m)
}

/// Whether a file holds LLVM IR rather than RYVEX IR.
fn is_llvm(path: &str) -> bool {
    path.ends_with(".ll")
}

/// The target of a file: the one its LLVM triple names (its architecture,
/// and Windows or macOS when it says so), or this host. Big-endian
/// PowerPC64 Linux is ELFv1 when the data layout says so (`Fi64`, the
/// alignment of function pointers clang writes for ELFv1), ELFv2 otherwise:
/// the triple is the same for both.
pub(crate) fn default_target(path: &str) -> Target {
    let arch = ryvex_codegen::Arch::host().unwrap_or(ryvex_codegen::Arch::X86_64);
    let host = Target::new(arch, ryvex_codegen::Os::host().unwrap_or_default());
    if !is_llvm(path) {
        return host;
    }
    let Ok(text) = std::fs::read_to_string(path) else { return host };
    let quoted = |key: &str| text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(" = \"")?.split('"').next());
    let Some(mut target) = quoted("target triple").and_then(ryvex_llvm::module_target) else { return host };
    let elfv1 = quoted("target datalayout").is_some_and(|layout| layout.split('-').any(|spec| spec == "Fi64"));
    if elfv1 && target == Target::new(ryvex_codegen::Arch::Ppc64, ryvex_codegen::Os::Linux) {
        target = Target::PPC64_ELFV1;
    }
    target
}

/// The triple a file of LLVM IR names.
fn triple_of(path: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let line = text.lines().find_map(|l| l.strip_prefix("target triple = \""))?;
    line.split('"').next().map(str::to_string)
}

fn read(path: &str) -> Result<ryvex_ir::Module, String> {
    read_for(path, default_target(path))
}

/// Imports and verifies a module of LLVM IR for `target`: its layout and
/// its calling conventions are those of the architecture and of the system.
/// `debug`: with its debugging information, for a build at the level given.
fn read_llvm(path: &str, target: Target, debug: Option<ryvex_opt::Level>) -> Result<ryvex_llvm::Imported, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let imported = match debug {
        Some(level) => ryvex_llvm::parse_debug(&text, level == ryvex_opt::Level::O0)
            .and_then(|m| ryvex_llvm::translate_for(&m, target)),
        None => ryvex_llvm::import_for(&text, target),
    };
    let imported = imported.map_err(|e| format!("{path}: {e}"))?;
    ryvex_ir::verify::module_jobs(&imported.module, ryvex_opt::jobs()).map_err(|e| format!("{path}: {e}"))?;
    Ok(imported)
}

/// Reads and verifies a module; LLVM IR is imported for `target`, and
/// WebAssembly in the byte order of its architecture: the memory of a module
/// is little-endian everywhere. The data of a Java program is written in the
/// byte order of the target. What runs the module of LLVM IR has no C
/// library: its `main` calls its static constructors and destructors
/// ([`ryvex_llvm::translate::structors_in_main`]); `ryvex ir build` keeps
/// them in their sections for the C library.
pub(crate) fn read_for(path: &str, target: Target) -> Result<ryvex_ir::Module, String> {
    let arch = target.arch;
    refuse_import(path, arch)?;
    if path.ends_with(".wasm") {
        let options = ryvex_wasm_import::Options { byte_order: arch.byte_order(), ..Default::default() };
        return read_wasm(path, &options);
    }
    if is_java(path) {
        return read_java(path, arch.byte_order());
    }
    if is_llvm(path) {
        let mut m = read_llvm(path, target, None)?.without_assembly().map_err(|e| format!("{path}: {e}"))?;
        ryvex_llvm::translate::structors_in_main(&mut m).map_err(|e| format!("{path}: {e}"))?;
        return Ok(m);
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let m = ryvex_ir::parse::module_jobs(&text, ryvex_opt::jobs()).map_err(|e| format!("{path}: {e}"))?;
    ryvex_ir::verify::module_jobs(&m, ryvex_opt::jobs()).map_err(|e| format!("{path}: {e}"))?;
    Ok(m)
}

/// The importers of WebAssembly and Java write modules for targets of
/// 64-bit pointers: their files are refused for i686, RISC-V 32 and ARMv7.
/// LLVM IR is imported for them, as the conventions its triple names.
fn refuse_import(path: &str, arch: ryvex_codegen::Arch) -> Result<(), String> {
    let language = if path.ends_with(".wasm") {
        "a WebAssembly module"
    } else if is_java(path) {
        "Java bytecode"
    } else {
        return Ok(());
    };
    if arch.pointer_bits() == 32 && arch != ryvex_codegen::Arch::Wasm32 {
        return Err(format!(
            "{path}: {language} is not imported for {} yet (its pointers are 32-bit): \
             only files of the RYVEX IR and of LLVM IR are built for it here (C goes through ryvex cc)",
            arch.name()
        ));
    }
    Ok(())
}

fn read_wasm(path: &str, options: &ryvex_wasm_import::Options) -> Result<ryvex_ir::Module, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let m = ryvex_wasm_import::import(&bytes, options).map_err(|e| format!("{path}: {e}"))?;
    ryvex_ir::verify::module_jobs(&m, ryvex_opt::jobs()).map_err(|e| format!("{path}: {e}"))?;
    Ok(m)
}

/// How a WebAssembly module becomes a native program: WASI reaches the
/// process (arguments, environment, input, clocks), and the memory may grow
/// to the 4 GiB of wasm32, reserved as zeros that cost nothing in an
/// executable. An object keeps the default reservation, which it holds.
///
/// A Windows image is at most 2 GiB: the memory may grow to 1 GiB there.
/// The executables of macOS are linked from an object, which cannot hold
/// zeros after the bytes of the memory without writing them: there the
/// program copies the first bytes of its memory when it starts.
fn wasm_program_options(object: bool, arch: ryvex_codegen::Arch, os: ryvex_codegen::Os) -> ryvex_wasm_import::Options {
    let default = ryvex_wasm_import::Options::default();
    let memory_growth_pages = match (object, os) {
        (true, _) => default.memory_growth_pages,
        (false, ryvex_codegen::Os::Windows) => 16384,
        (false, _) => 65536,
    };
    let memory_image = !object && os == ryvex_codegen::Os::Macos;
    let byte_order = arch.byte_order();
    ryvex_wasm_import::Options { system: true, memory_growth_pages, memory_image, byte_order, ..default }
}

/// The extensions of x86-64 that `-march=`, `-msse4.1`, `-mno-avx`... ask
/// for, in their order (see [`ryvex_codegen::cpu::Features::option`]):
/// for x86-64 and i686 only, but `-march=` of RISC-V
/// ([`ryvex_codegen::cpu::Features::march_riscv`]).
fn cpu_of(options: &[String], arch: ryvex_codegen::Arch) -> Result<ryvex_codegen::cpu::Features, String> {
    let mut cpu = ryvex_codegen::cpu::Features::BASELINE;
    for a in options {
        if let (Some(name), ryvex_codegen::Arch::Riscv64 | ryvex_codegen::Arch::Riscv32) =
            (a.strip_prefix("-march="), arch)
        {
            let wide = arch == ryvex_codegen::Arch::Riscv64;
            cpu = ryvex_codegen::cpu::Features::march_riscv(name, wide).map_err(|e| format!("{a}: {e}"))?;
            continue;
        }
        if !matches!(arch, ryvex_codegen::Arch::X86_64 | ryvex_codegen::Arch::I686) {
            return Err(format!("{a}: the processors of x86, not of {}", arch.name()));
        }
        cpu = cpu.option(a).expect("an option about the processor")?;
    }
    Ok(cpu)
}

/// Removes `-O0`, `-O1` or `-O2` from the arguments; the last one wins.
fn take_level(args: &mut Vec<String>, default: ryvex_opt::Level) -> ryvex_opt::Level {
    use ryvex_opt::Level;
    let mut level = default;
    args.retain(|a| {
        level = match a.as_str() {
            "-O0" => Level::O0,
            "-O1" => Level::O1,
            "-O2" => Level::O2,
            _ => return true,
        };
        false
    });
    level
}

/// Reads, verifies and optimizes a module.
fn read_opt(path: &str, level: ryvex_opt::Level) -> Result<ryvex_ir::Module, String> {
    read_opt_for(path, default_target(path), level)
}

/// Reads, verifies and optimizes a module for a target: the optimizer reads
/// the bytes of values in the order of its architecture.
fn read_opt_for(path: &str, target: Target, level: ryvex_opt::Level) -> Result<ryvex_ir::Module, String> {
    let mut m = read_for(path, target)?;
    ryvex_opt::optimize_for(&mut m, level, target.arch.data_layout());
    Ok(m)
}

/// Reads the pipelines of passes of a file, as `ryvex ir tune` writes it:
/// that of the module, and those of functions by name.
fn read_pipeline(path: &str) -> Result<ryvex_opt::Plan, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    ryvex_opt::Plan::parse(&text).map_err(|e| format!("{path}: {e}"))
}

/// Says which functions a plan names that the module does not have: their
/// pipelines do nothing.
fn warn_missing(plan: &ryvex_opt::Plan, m: &ryvex_ir::Module) {
    let missing = plan.missing(m);
    if !missing.is_empty() {
        let names: Vec<String> = missing.iter().map(|n| format!("@{n}")).collect();
        eprintln!("     ryvex --passes: no function {} in the module: its pipeline is not used", names.join(", "));
    }
}

/// Takes `--target TARGET` out of the arguments.
fn take_target(args: &mut Vec<String>) -> Result<Option<Target>, String> {
    let Some(i) = args.iter().position(|a| a == "--target") else { return Ok(None) };
    if i + 1 >= args.len() {
        return Err("--target needs a target".into());
    }
    let name = args.remove(i + 1);
    args.remove(i);
    Ok(Some(Target::parse(&name).ok_or(format!("unknown target {name}"))?))
}

pub fn command(mut args: Vec<String>) -> Result<ExitCode, String> {
    if args.is_empty() || matches!(args[0].as_str(), "help" | "-h" | "--help") {
        print!("{HELP}\n{}\n", crate::linkopt::HELP);
        return Ok(ExitCode::SUCCESS);
    }
    let sub = args.remove(0);
    if sub == "lsp" {
        crate::lsp::serve()?;
        return Ok(ExitCode::SUCCESS);
    }
    // `ryvex ir jit --watch FILE`: the option before the file.
    if matches!(sub.as_str(), "run" | "jit") && args.first().is_some_and(|a| a == "--watch") {
        args.rotate_left(1);
    }
    if sub != "build"
        && args.iter().take_while(|a| *a != "--").any(|a| a == "--compiler" || a.starts_with("--compiler="))
    {
        return Err(format!("--compiler is an option of ryvex ir build: ryvex ir {sub} is the work of RYVEX alone"));
    }
    // `ryvex ir build --compiler NAME FILE`: the option before the file.
    let words = args.first().map_or(0, |a| match a.as_str() {
        "--compiler" => 2,
        a => a.starts_with("--compiler=") as usize,
    });
    if words < args.len() {
        args.rotate_left(words);
    }
    let file = if args.is_empty() { return Err(format!("ryvex ir {sub}: which file?")) } else { args.remove(0) };
    if is_java(&file) {
        take_java_options(&mut args)?;
    }
    match sub.as_str() {
        "check" => {
            let m = read(&file)?;
            let insts: usize = m.functions.iter().map(|f| f.size()).sum();
            println!(
                "{file}: valid — {} functions, {} data objects, {insts} instructions",
                m.functions.len(),
                m.data.len()
            );
            Ok(ExitCode::SUCCESS)
        }
        "print" => {
            print!("{}", read(&file)?);
            Ok(ExitCode::SUCCESS)
        }
        "opt" => {
            let level = take_level(&mut args, ryvex_opt::Level::O2);
            let target = take_target(&mut args)?.unwrap_or_else(|| default_target(&file));
            let arch = target.arch;
            let mut passes: Vec<String> = vec![];
            let mut plugins: Vec<String> = vec![];
            let mut pipeline = None;
            while !args.is_empty() {
                match args.remove(0).as_str() {
                    "--pass" if !args.is_empty() => passes.push(args.remove(0)),
                    "--passes" if !args.is_empty() => pipeline = Some(read_pipeline(&args.remove(0))?),
                    "--plugin" if !args.is_empty() => plugins.push(args.remove(0)),
                    a => return Err(format!("unknown option {a}")),
                }
            }
            if pipeline.is_some() && !passes.is_empty() {
                return Err("--pass and --passes: choose one".into());
            }
            let mut registry = ryvex_sdk::plugin::Registry::with_builtins_for(arch.data_layout());
            for p in &plugins {
                let info = registry.load_plugin(p).map_err(|e| e.to_string())?;
                eprintln!("     ryvex loaded plugin {} {} ({})", info.name, info.version, info.passes.join(", "));
            }
            let mut m = read_for(&file, target)?;
            if passes.is_empty() {
                // The optimizer, then every pass of the plugins.
                match &pipeline {
                    Some(p) => {
                        warn_missing(p, &m);
                        ryvex_opt::optimize_plan(&mut m, p, arch.data_layout())
                    }
                    None => ryvex_opt::optimize_for(&mut m, level, arch.data_layout()),
                }
                passes = registry.plugins().iter().flat_map(|p| p.passes.clone()).collect();
            }
            registry.run_pipeline(&passes, &mut m).map_err(|e| e.to_string())?;
            ryvex_ir::verify::module_jobs(&m, ryvex_opt::jobs()).map_err(|e| format!("after the optimizer: {e}"))?;
            print!("{m}");
            Ok(ExitCode::SUCCESS)
        }
        "run" | "jit" if args.iter().any(|a| a == "--watch") => {
            let level = take_level(&mut args, ryvex_opt::Level::O2);
            crate::watch::command(&file, level, args)
        }
        "run" => {
            let trace = args.iter().any(|a| a == "--trace");
            args.retain(|a| a != "--trace");
            let level = take_level(&mut args, ryvex_opt::Level::O0);
            let target = take_target(&mut args)?.unwrap_or_else(|| default_target(&file));
            let arch = target.arch;
            let mut m = read_opt_for(&file, target, level)?;
            ryvex_codegen::tls::in_one_thread(&mut m)?;
            let entry = m.function("main").ok_or("no function @main")?;
            let values: Vec<u64> = args
                .iter()
                .map(|a| a.parse::<i64>().map(|x| x as u64).map_err(|_| format!("{a} is not an integer")))
                .collect::<Result<_, _>>()?;
            if values.len() != entry.params.len() {
                return Err(format!("@main takes {} arguments", entry.params.len()));
            }
            let mut it = ryvex_ir::interp::Interpreter::with_layout(&m, arch.data_layout()).map_err(|e| e.message)?;
            it.fuel = 10_000_000_000;
            if trace {
                it.trace = Some(Box::new(|f, b, v, x, depth| {
                    let ty = f.value_type(v);
                    let shown = if ty.is_float() {
                        let x =
                            if ty == ryvex_ir::Type::F32 { f32::from_bits(x as u32) as f64 } else { f64::from_bits(x) };
                        format!("{x:?}")
                    } else {
                        format!("{} ({x:#x})", ty.sext(x))
                    };
                    let line = ryvex_ir::print::inst_line(f, v);
                    eprintln!(
                        "{:indent$}@{} {b}  {line}  => {shown}",
                        "",
                        f.name,
                        indent = 2 * depth.saturating_sub(1)
                    );
                }));
            }
            let out = it.run("main", &values).map_err(|e| e.message)?;
            use std::io::Write;
            std::io::stdout().write_all(&out.stdout).map_err(|e| e.to_string())?;
            std::io::stderr().write_all(&out.stderr).map_err(|e| e.to_string())?;
            Ok(ExitCode::from(out.code as u8))
        }
        "jit" => {
            let level = take_level(&mut args, ryvex_opt::Level::O2);
            if let Some(a) = args.first() {
                return Err(format!("unknown option {a}"));
            }
            let m = read_opt(&file, level)?;
            let f = m.function("main").ok_or("no function @main")?;
            if !f.params.is_empty() || f.ret.is_some_and(|t| t.is_float()) {
                return Err("ryvex ir jit runs a @main without parameters that returns an integer or nothing".into());
            }
            let jit = ryvex_jit::Jit::new(&m).map_err(|e| e.0)?;
            // SAFETY: @main takes nothing and returns an integer in rax or x0
            // (or nothing).
            let main: extern "C" fn() -> i64 = unsafe { jit.get("main") }.ok_or("no @main")?;
            let code = main();
            Ok(ExitCode::from(if f.ret.is_some() { code as u8 } else { 0 }))
        }
        "debug" => {
            if let Some(a) = args.first() {
                return Err(format!("unknown option {a}"));
            }
            let text = std::fs::read_to_string(&file).map_err(|e| format!("cannot read {file}: {e}"))?;
            let m = read(&file)?;
            ryvex_debug::repl(&m, &text, std::io::stdin().lock(), std::io::stdout().lock())
                .map_err(|e| e.to_string())?;
            Ok(ExitCode::SUCCESS)
        }
        "build" => build(&file, args),
        "predict" => predict(&file, args),
        "bench" => bench(&file, args),
        "tune" => crate::tune::tune(&file, args),
        other => Err(format!("unknown command \"ryvex ir {other}\" (ryvex ir help lists them)")),
    }
}

/// `ryvex ir build`, by the compiler the user chooses
/// ([`crate::compiler`]).
fn build(file: &str, mut args: Vec<String>) -> Result<ExitCode, String> {
    use crate::compiler::{self, Choice, Language, Origin};
    let given = compiler::take_option(&mut args)?;
    let selected = compiler::choose(&ryvex_cache::Home::locate(), Language::LlvmIr, given)?;
    if selected.choice == Choice::Llvm {
        if is_llvm(file) {
            return crate::llvm_build::build(file, args, selected.origin);
        }
        let why = crate::llvm_build::not_for_llvm(file);
        match selected.origin {
            Origin::Command => {
                return Err(format!("--compiler llvm: {file} is {why}: it is built by RYVEX alone"));
            }
            Origin::Environment | Origin::KeptForAll => {
                eprintln!("     ryvex: {file} is {why}: RYVEX builds it, llvm ({}) is not for it", selected.origin);
            }
            _ => {}
        }
    }
    let mut read = false;
    build_by_ryvex(file, args, None, &mut read).map_err(|e| {
        // An error of the command itself is the same for both.
        if !read || !is_llvm(file) {
            return e;
        }
        format!("{e}\n{}", compiler::with_llvm(&format!("ryvex ir build {file} --compiler llvm"), Language::LlvmIr))
    })
}

/// The object of a file of LLVM IR for a driver of another language, which
/// says itself what it does: `name` is the source, for the store of the
/// builds and for `--explain`.
pub(crate) fn object_of(file: &str, name: &str, args: Vec<String>) -> Result<(), String> {
    // A triple RYVEX does not know would be read as this host's.
    let text = std::fs::read_to_string(file).map_err(|e| format!("cannot read {file}: {e}"))?;
    let triple = text.lines().find_map(|l| l.strip_prefix("target triple = \"")?.split('"').next());
    if let Some(triple) = triple.filter(|t| ryvex_llvm::module_target(t).is_none()) {
        return Err(format!("RYVEX does not compile for {triple}"));
    }
    drop(text);
    build_by_ryvex(file, args, Some(name), &mut false).map(|_| ())
}

thread_local! {
    /// Whether this thread makes the object of the build of another machine,
    /// which says itself what there is to say.
    static FOR_A_BUILD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The object of a module of LLVM IR for the build of another machine, laid
/// out as this thread is told; an error for whatever that build is to do
/// itself: what it has to say, and the assembly out of the functions, which
/// can name files.
pub(crate) fn object_of_a_build(text: &str, level: &str, debug: bool) -> Result<Vec<u8>, String> {
    struct Back;
    impl Drop for Back {
        fn drop(&mut self) {
            FOR_A_BUILD.set(false);
        }
    }
    let scratch = crate::steps::Scratch::new("worker")?;
    let [ll, object] = ["unit.ll", "unit.o"].map(|name| scratch.file(name));
    std::fs::write(&ll, text).map_err(|e| format!("cannot write {}: {e}", ll.display()))?;
    let mut args = vec!["--object", level, "--cache", "off", "-o"].into_iter().map(String::from).collect::<Vec<_>>();
    args.push(object.to_string_lossy().into_owned());
    args.extend(debug.then(|| "-g".to_string()));
    FOR_A_BUILD.set(true);
    let _back = Back;
    object_of(&ll.to_string_lossy(), "the unit of a build", args)?;
    std::fs::read(&object).map_err(|e| format!("cannot read {}: {e}", object.display()))
}

/// `read` is set once the command is read, when what follows is about the
/// file. `source` names what the file comes from, and is given by the
/// drivers that print what they do themselves.
fn build_by_ryvex(
    file: &str,
    mut args: Vec<String>,
    source: Option<&str>,
    read: &mut bool,
) -> Result<ExitCode, String> {
    let level_given = args.iter().any(|a| matches!(a.as_str(), "-O0" | "-O1" | "-O2"));
    let mut level = take_level(&mut args, ryvex_opt::Level::O2);
    let mut debug = args.iter().any(|a| a == "-g");
    args.retain(|a| a != "-g");
    let for_a_build = FOR_A_BUILD.get();
    let explain = crate::incremental::take_explain(&mut args) && !for_a_build;
    let mut policy = crate::incremental::take_policy(&mut args)?;
    if debug && !is_llvm(file) {
        // The lines of the text are part of what -g makes: nothing is kept.
        policy.retention = ryvex_cache::Retention::Ephemeral;
    }
    if debug && !level_given {
        // The lines of the text are those of the module as written.
        level = ryvex_opt::Level::O0;
    }
    if debug && level != ryvex_opt::Level::O0 && !is_llvm(file) {
        eprintln!(
            "     ryvex: -g with -O1/-O2: the functions the optimizer changes get approximate lines (their calls) and \
             no values"
        );
    }
    // The loops aligned and the cold blocks last unless at -O0 (RYVEX_ALIGN
    // chooses otherwise).
    let layout = match for_a_build {
        true => ryvex_codegen::layout::current(),
        false => ryvex_codegen::layout::for_build(level as u8)?,
    };
    let _layout = ryvex_codegen::layout::scoped(layout);
    // What the build optimizes for, in the build attributes of ARMv7: as
    // clang's -O0, -O1 and -O2 say.
    let _goal = ryvex_codegen::opt_goal::scoped(Some(ryvex_codegen::opt_goal::Goal::of_level(level as u8)));
    let link = crate::linkopt::take(&mut args)?;
    let distributed = crate::dist::take_options(&mut args)?;
    if let Some(jobs) = distributed.as_ref().map(|o| o.jobs).filter(|&n| n > 0) {
        ryvex_opt::set_jobs(jobs);
    }
    let mut target = default_target(file);
    let mut out: Option<PathBuf> = None;
    let mut object = false;
    let mut pipeline = None;
    // --mingw ROOT: the toolchain of MinGW-w64 a Windows program is linked
    // with.
    let mut mingw_root: Option<PathBuf> = None;
    // -march=, -msse4.1, -mavx...: the processor of x86-64 the code is for.
    let mut cpu_options: Vec<String> = vec![];
    // -mstackrealign, -mno-stackrealign: the stack realigned on i686.
    let mut realign_option: Option<bool> = None;
    // -mthumb, -marm: Thumb-2 or A32 on ARMv7.
    let mut thumb_option: Option<bool> = None;
    // -fno-omit-frame-pointer, -fomit-frame-pointer: rbp as the frame
    // pointer on x86-64, s0 on RISC-V.
    let mut frame_option: Option<bool> = None;
    // -fPIC, -fPIE, -fno-pic: how the code reaches the symbols; -shared,
    // -pie, -no-pie: what is linked.
    let mut model_option: Option<Model> = None;
    let mut output = Output::Executable;
    while !args.is_empty() {
        let a = args.remove(0);
        match a.as_str() {
            "-mstackrealign" => realign_option = Some(true),
            "-mno-stackrealign" => realign_option = Some(false),
            "-fno-omit-frame-pointer" => frame_option = Some(true),
            "-fomit-frame-pointer" => frame_option = Some(false),
            "-fPIC" | "-fpic" => model_option = Some(Model::Pic),
            "-fPIE" | "-fpie" => model_option = Some(Model::Pie),
            "-fno-PIC" | "-fno-pic" | "-fno-PIE" | "-fno-pie" => model_option = Some(Model::Static),
            "-shared" => output = Output::Shared,
            "-pie" => output = Output::Pie,
            "-no-pie" => output = Output::Executable,
            "-mthumb" => thumb_option = Some(true),
            "-marm" => thumb_option = Some(false),
            _ if a.starts_with("-march=") || ryvex_codegen::cpu::Features::BASELINE.option(&a).is_some() => {
                cpu_options.push(a)
            }
            "--passes" if !args.is_empty() => pipeline = Some(read_pipeline(&args.remove(0))?),
            "--target" if !args.is_empty() => {
                let t = args.remove(0);
                target = ryvex_codegen::Target::parse(&t).ok_or(format!("unknown target {t}"))?;
            }
            "-o" if !args.is_empty() => out = Some(PathBuf::from(args.remove(0))),
            "--object" => object = true,
            "--mingw" if !args.is_empty() => mingw_root = Some(PathBuf::from(args.remove(0))),
            _ if a.starts_with("--mingw=") => mingw_root = Some(PathBuf::from(&a["--mingw=".len()..])),
            _ => return Err(format!("unknown option {a}")),
        }
    }
    *read = Path::new(file).is_file();
    if let Some(why) = target.is_android().then(|| ryvex_codegen::android::refused(target.arch)).flatten() {
        return Err(why);
    }
    if pipeline.is_some() {
        if debug {
            return Err("-g builds the module as written (-O0): not with --passes".into());
        }
        if explain {
            return Err("--explain: the predictor knows the levels, not the pipelines of --passes".into());
        }
        // The fingerprints of the predictor are those of a level: a build by
        // a pipeline keeps nothing.
        policy.retention = ryvex_cache::Retention::Ephemeral;
    }
    let (arch, os) = (target.arch, target.os);
    let linux = os.elf() || arch == ryvex_codegen::Arch::Wasm32;
    // What the system links: a program with a C library, or what only its
    // linkers make.
    let system_link = !object
        && arch != ryvex_codegen::Arch::Wasm32
        && (is_llvm(file) || target.is_freebsd() || output != Output::Executable);
    if output != Output::Executable {
        if object {
            return Err(format!("{}: --object writes an object: -fPIC makes one for it", output.flag()));
        }
        if !os.elf() || arch == ryvex_codegen::Arch::Wasm32 {
            return Err(format!(
                "{}: RYVEX makes position-independent code for Linux, FreeBSD and Android, not for {}",
                output.flag(),
                target.name()
            ));
        }
        if !is_llvm(file) && !file.ends_with(".ry-ir") {
            return Err(format!("{}: for files of the RYVEX IR and of LLVM IR, not for {file}", output.flag()));
        }
        if debug && !is_llvm(file) {
            return Err(format!("{}: -g is for executables of fixed address", output.flag()));
        }
        crate::linkopt::refuse(&link, &format!("{} is linked by the linker of the system", output.flag()))?;
    }
    if mingw_root.is_some() && (os != ryvex_codegen::Os::Windows || !is_llvm(file) || object) {
        return Err(format!(
            "--mingw names the toolchain a Windows executable of LLVM IR is linked with: not for {}",
            if object {
                "an object".to_string()
            } else if is_llvm(file) {
                target.name()
            } else {
                file.to_string()
            }
        ));
    }
    if object {
        crate::linkopt::refuse(&link, "--object writes an object for another linker")?;
    } else if arch == ryvex_codegen::Arch::Wasm32 || !linux {
        crate::linkopt::refuse(&link, &format!("{} executables are not linked that way", target.name()))?;
    } else if is_llvm(file) {
        crate::linkopt::refuse(&link, "a program of LLVM IR is linked by the system C compiler, with libc")?;
    }
    // What the code generation for macOS is told about the calls of a module
    // of LLVM IR.
    let mut variadic = vec![];
    // The symbols LLVM IR says are hidden.
    let (mut hidden, mut protected) = (vec![], vec![]);
    // How LLVM IR says its code is to reach the symbols.
    let mut model = Model::Static;
    if arch != ryvex_codegen::Arch::Wasm32 {
        refuse_import(file, arch)?;
    }
    // The extensions of x86-64 the code may use: those the options name,
    // else those of the functions of LLVM IR (their "target-cpu" and
    // "target-features"), else the baseline.
    let mut cpu = cpu_of(&cpu_options, arch)?;
    // The stack realigned by every function of i686: as the options say,
    // else as LLVM IR asks ("stackrealign").
    let mut realign = realign_option.unwrap_or(false);
    // Thumb-2 on ARMv7: as the options say, else as LLVM IR says.
    let mut thumb = thumb_option.unwrap_or(false);
    // The frame pointer of x86-64 and RISC-V: as the options say, else as LLVM IR
    // asks ("frame-pointer"="all").
    let mut frame_pointer = frame_option.unwrap_or(false);
    // The bytes below rsp, unless LLVM IR says a function leaves them.
    let mut red_zone = true;
    // The stack of x86-64 aligned to 16 at a call, or to 8, as LLVM IR says.
    let mut stack_align = 16;
    // Each page of the large frames touched, as LLVM IR says.
    let mut stack_probes = false;
    // The registers made 0 before a return, as LLVM IR says.
    let mut zero_regs = None;
    // What the processor checks of the jumps and the returns, and whether
    // there may be tables of jumps, as LLVM IR says.
    let (mut protection, mut jump_tables) = (ryvex_codegen::branch_protection::Protection::default(), true);
    // The assembly LLVM IR has out of its functions, as an object: its
    // mistakes are told before anything is compiled.
    let mut part = None;
    // What the marks for a debugger in a module of LLVM IR mean.
    let mut debug_info = None;
    // The names of a module of LLVM IR for WebAssembly for its host.
    let mut interface = ryvex_codegen::wasm::Interface::default();
    let mut m = if file.ends_with(".wasm") && arch != ryvex_codegen::Arch::Wasm32 {
        read_wasm(file, &wasm_program_options(object, arch, os))?
    } else if is_llvm(file) {
        let wanted = debug && ryvex_debug::marks::supported(target);
        let mut imported = read_llvm(file, target, wanted.then_some(level))?;
        debug_info = imported.debug;
        if for_a_build && (!imported.assembly.is_empty() || debug && debug_info.is_none()) {
            return Err("left to the build".into());
        }
        if debug && !wanted {
            eprintln!("     ryvex: {}: -g writes no debugging information there: built without", target.name());
        } else if debug && debug_info.is_none() {
            eprintln!("     ryvex: {file} has no debugging information (its front-end writes it with -g)");
        }
        debug = false;
        variadic = imported.variadic;
        (hidden, protected) = (imported.hidden, imported.protected);
        interface = imported.wasm;
        part = crate::cc::assemble_module(&imported.assembly, target, file)?;
        // The programs of Swift are linked at a fixed address.
        if !imported.module.functions.iter().any(|f| f.uses_swift()) {
            model = imported.model;
        }
        if cpu_options.is_empty() {
            cpu = imported.cpu;
        } else {
            imported.module.functions.iter_mut().for_each(|f| f.cpu = None);
        }
        if realign_option.is_none() {
            realign = imported.stack_realign;
        }
        if thumb_option.is_none() {
            thumb = imported.thumb;
        }
        if frame_option.is_none() {
            frame_pointer = imported.frame_pointer;
        }
        red_zone = imported.red_zone;
        stack_align = imported.stack_align;
        stack_probes = imported.stack_probes;
        zero_regs = imported.zero_regs;
        (protection, jump_tables) = (imported.protection, imported.jump_tables);
        imported.module
    } else {
        read_for(file, target)?
    };
    let _cpu = ryvex_codegen::cpu::scoped(cpu);
    let c = interface.c;
    if c && !object {
        // The host of a module alone gives what it does not define: that of
        // a system is linked with the C library of the system.
        if let Some(t) = triple_of(file).filter(|t| crate::llvm_build::has_system(t)) {
            return Err(format!(
                "{t}: a program for that system is linked with its C library: --object, then the linker of its \
                 compiler, or ryvex c++ --target={t}, which does both"
            ));
        }
        ryvex_llvm::translate::structors_in_main(&mut m).map_err(|e| format!("{file}: {e}"))?;
    }
    let _wasm = ryvex_codegen::wasm::scoped(interface);
    // clang writes no goal of the build in the attributes of Android.
    let _android = target.is_android().then(|| ryvex_codegen::opt_goal::scoped(None));
    let _realign = ryvex_codegen::realign::scoped(realign && arch == ryvex_codegen::Arch::I686);
    let _thumb = ryvex_codegen::thumb::scoped(thumb && arch == ryvex_codegen::Arch::Armv7);
    // Position-independent code as the options say, else as LLVM IR says
    // ("PIC Level", "PIE Level"), and what -shared and -pie need at the
    // least. The executables RYVEX links itself have a fixed address.
    let model = match (model_option.unwrap_or(model), output) {
        _ if !os.elf() || !(object || system_link) => Model::Static,
        (Model::Pic, _) | (_, Output::Shared) => Model::Pic,
        (Model::Pie, _) | (_, Output::Pie) => Model::Pie,
        // All that another linker than RYVEX's binds, as ryvex cc has it.
        _ if crate::cc::mips_n64(target) => Model::Pie,
        _ => Model::Static,
    };
    let position = ryvex_codegen::pic::Position {
        protected: protected.into_iter().collect(),
        ..ryvex_codegen::pic::Position::new(model, hidden)
    };
    let _position = crate::cc::Positioned::new(crate::cc::for_the_system(position, target));
    let _zone = ryvex_codegen::red_zone::scoped(red_zone);
    let _stack = ryvex_codegen::overalign::scoped(stack_align);
    let _probes = ryvex_codegen::stack_probes::scoped(stack_probes);
    let _zeros = ryvex_codegen::zero_regs::scoped(zero_regs);
    let _protection = crate::cc::protected(protection, &m);
    let _tables = ryvex_codegen::switches::scoped(jump_tables);
    let _frame = ryvex_codegen::frame_pointer::scoped(frame_pointer && crate::driver::frame_pointer_kept(arch));
    // With a cache that outlives the command, the work of earlier builds on
    // the same functions is reused (see `incremental`).
    let mut incremental = crate::incremental::Incremental::start(
        crate::incremental::build("ir", source.unwrap_or(file), target, level),
        &m,
        policy,
        explain,
    );
    if let Some(options) = distributed {
        if c {
            eprintln!("     ryvex distributed: {}: LLVM IR is compiled here", target.name());
        } else if debug || debug_info.is_some() {
            eprintln!(
                "     ryvex distributed: {}: compiled here with -g (the map of the code is made as it is compiled)",
                target.name()
            );
        } else {
            crate::incremental::distribute(&mut incremental, options, target, level);
        }
    }
    if let Some(p) = &pipeline {
        warn_missing(p, &m);
    }
    // The pointers of LLVM IR have 4 bytes on WebAssembly, those of the IR of
    // RYVEX 8.
    let layout = if c { ryvex_wasm::C_LAYOUT } else { arch.data_layout() };
    incremental.run(|| match &pipeline {
        Some(p) => ryvex_opt::optimize_plan(&mut m, p, layout),
        None => ryvex_opt::optimize_for(&mut m, level, layout),
    });
    // The stack protector the functions ask for (the `ssp`, `sspstrong`
    // and `sspreq` of LLVM IR), decided once they are optimized.
    ryvex_codegen::stack_protector::protect_module(&mut m, target);
    let m = m;
    let stem = Path::new(file).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or("out".into());
    let windows = os == ryvex_codegen::Os::Windows;
    let ext = match (arch, object) {
        (ryvex_codegen::Arch::Wasm32, true) if c => ".o",
        (ryvex_codegen::Arch::Wasm32, _) => ".wasm",
        (_, true) if windows => ".obj",
        (_, true) => ".o",
        _ if windows => ".exe",
        _ => "",
    };
    let out = out.unwrap_or_else(|| PathBuf::from(format!("{stem}{ext}")));
    if std::fs::canonicalize(&out).ok() == std::fs::canonicalize(file).ok() {
        return Err(format!("{} would overwrite the input: choose another name with -o", out.display()));
    }
    // The executables of FreeBSD are linked with its C library, which their
    // requests to the system call: from the IR as from LLVM IR.
    if system_link {
        if debug && target.is_freebsd() {
            return Err("-g is for Linux executables of the ELF targets, not those of FreeBSD: build an object".into());
        }
        if debug {
            return Err("-g is for files of the RYVEX IR".into());
        }
        // A Windows program that unwinds, or that needs the C++ library, is
        // linked with the run-time of a toolchain of MinGW-w64; any other
        // with it when --mingw names one.
        let mingw = windows && (mingw_root.is_some() || needs_mingw(&m));
        let linker = if mingw {
            if m.function("main").is_none() {
                return Err("no main function".into());
            }
            let bytes = incremental.run(|| llvm_program(&m, &variadic, target, true)).map_err(|e| e.0)?;
            let request = crate::mingw::Request {
                arch,
                root: mingw_root.as_deref(),
                cxx: uses_cxx(&m),
                out: &out,
                verbose: false,
            };
            let pieces = vec![crate::mingw::Piece::Object { name: format!("{stem}.obj"), bytes }];
            let sysroot = crate::mingw::link(&request, pieces).map_err(|e| {
                if needs_mingw(&m) && mingw_root.is_none() {
                    format!("a Windows program that unwinds or uses the C++ library is linked with MinGW-w64: {e}")
                } else {
                    e
                }
            })?;
            crate::mingw::described(&sysroot)
        } else if !linux {
            // The backends of macOS and Windows keep the code of each
            // function (the table of the functions with variable arguments
            // in their keys).
            let bytes = incremental.run(|| llvm_program(&m, &variadic, target, false)).map_err(|e| e.0)?;
            std::fs::write(&out, bytes).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755));
            if windows { "RYVEX with msvcrt.dll" } else { "ld64.lld" }.to_string()
        } else {
            let compile = || {
                let bytes = match &debug_info {
                    Some(info) => with_metadata(&m, info, target, level != ryvex_opt::Level::O0)?,
                    None => crate::targets::compile_for(&m, target, true).map_err(|e| e.0)?,
                };
                crate::cc::joined(part.take(), bytes, file)
            };
            incremental.run(|| link_object(&Runtime::of(&m), target, output, &out, "--object", &[], compile))?;
            Runtime::of(&m).linker(target).to_string()
        };
        eprintln!("     ryvex wrote {} ({}, linked by {linker}), by RYVEX", out.display(), target.name());
        incremental.finish();
        return Ok(ExitCode::SUCCESS);
    }
    // The options of the binary optimizer, for this module.
    let link_options = match &link {
        Some(request) => Some(crate::linkopt::options_for(request, &m, arch.data_layout())?),
        None => None,
    };
    let linked = |compile: &mut dyn FnMut() -> Result<Vec<u8>, String>| -> Result<Vec<u8>, String> {
        match &link_options {
            Some(options) => {
                let (bytes, reports) = ryvex_codegen::linkopt::with(options.clone(), compile);
                crate::linkopt::print(&reports);
                bytes
            }
            None => compile(),
        }
    };
    let bytes = if debug {
        if arch == ryvex_codegen::Arch::Wasm32 || object || !linux {
            return Err(
                "-g is for Linux executables of the ELF targets: not objects, WebAssembly, macOS or Windows".into()
            );
        }
        let path = std::fs::canonicalize(file).map_err(|e| format!("{file}: {e}"))?;
        let dir = path.parent().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default();
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let text = std::fs::read_to_string(&path).map_err(|e| format!("cannot read {file}: {e}"))?;
        // The lines are written from the symbols of the executable once it
        // is linked: they follow the functions that moved or went. Folded
        // functions would share their addresses, and their lines: with -g,
        // each keeps its own.
        if let Some(options) = &link_options
            && options.icf
        {
            eprintln!("     ryvex link-opt: with -g, identical functions are not folded (each keeps its lines)");
        }
        let options = link_options.clone().map(|o| ryvex_codegen::linkopt::Options { icf: false, ..o });
        // Each backend gives the map of its code while it compiles.
        let with_lines = || {
            ryvex_debug::native::executable_with(&m, &text, &name, &dir, &mut |m| {
                crate::targets::compile_for(m, target, false).map_err(|e| e.0)
            })
        };
        match options {
            Some(options) => {
                let (bytes, reports) = ryvex_codegen::linkopt::with(options, with_lines);
                crate::linkopt::print(&reports);
                bytes?
            }
            None => with_lines()?,
        }
    } else if let Some(info) = &debug_info {
        let bytes = incremental.run(|| with_metadata(&m, info, target, level != ryvex_opt::Level::O0))?;
        crate::cc::joined(part.take(), bytes, file)?
    } else if is_llvm(file) && !linux {
        // What the module calls with variable arguments is in the keys of
        // the code of its functions.
        incremental.run(|| llvm_program(&m, &variadic, target, object)).map_err(|e| e.0)?
    } else {
        let bytes =
            linked(&mut || incremental.run(|| crate::targets::compile_for(&m, target, object)).map_err(|e| e.0))?;
        crate::cc::joined(part.take(), bytes, file)?
    };
    std::fs::write(&out, bytes).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    if !object && arch != ryvex_codegen::Arch::Wasm32 {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755));
    }
    if source.is_none() {
        eprintln!("     ryvex wrote {} ({}), by RYVEX", out.display(), target.name());
    }
    incremental.finish();
    Ok(ExitCode::SUCCESS)
}

/// `ryvex ir predict FILE`: what `ryvex ir build FILE` would compile again,
/// and why, from the fingerprints of its functions and those the last build
/// kept.
fn predict(file: &str, mut args: Vec<String>) -> Result<ExitCode, String> {
    let level = take_level(&mut args, ryvex_opt::Level::O2);
    let policy = crate::incremental::take_policy(&mut args)?;
    let target = take_target(&mut args)?.unwrap_or_else(|| default_target(file));
    if let Some(a) = args.first() {
        return Err(format!("unknown option {a}"));
    }
    let m = if file.ends_with(".wasm") && target.arch != ryvex_codegen::Arch::Wasm32 {
        read_wasm(file, &wasm_program_options(false, target.arch, target.os))?
    } else if is_llvm(file) {
        // As `ryvex ir build` reads it.
        read_llvm(file, target, None)?.module
    } else {
        read_for(file, target)?
    };
    crate::incremental::predict(crate::incremental::build("ir", file, target, level), &m, &policy);
    Ok(ExitCode::SUCCESS)
}

/// The object or the executable of a module imported from LLVM IR for
/// Windows or macOS: a program from an LLVM front-end expects the C library
/// of its system. For Windows RYVEX links the executable itself, what the
/// module does not define imported from msvcrt.dll; for macOS `ld64.lld`
/// links it with libSystem. `variadic` is what the importer says about the
/// functions with variable arguments the module calls.
fn llvm_program(
    m: &ryvex_ir::Module,
    variadic: &[(String, usize)],
    target: Target,
    object: bool,
) -> ryvex_codegen::Result<Vec<u8>> {
    use ryvex_codegen::{Arch, Backend, Os};
    if !object && m.function("main").is_none() {
        return Err(ryvex_codegen::Error("no main function".into()));
    }
    match (target.os, target.arch) {
        (Os::Macos, Arch::Aarch64 | Arch::X86_64) => {
            let obj = if target.arch == Arch::Aarch64 {
                let mut table = ryvex_a64::darwin::Variadic::new();
                for (name, named) in variadic {
                    table.add(name, *named);
                }
                ryvex_a64::darwin::compile(m, &table)?
            } else {
                ryvex_x64::X64.compile_for(m, Os::Macos)?
            };
            let bytes = ryvex_codegen::write_object(&obj)?;
            if object { Ok(bytes) } else { ryvex_codegen::ld64::link_executable(target.arch, &[bytes]) }
        }
        (Os::Windows, Arch::X86_64) if object => {
            ryvex_codegen::write_object(&ryvex_x64::X64.compile_for(m, Os::Windows)?)
        }
        (Os::Windows, Arch::Aarch64) if object => {
            ryvex_codegen::write_object(&ryvex_a64::windows::compile(m, &ryvex_a64::windows::variadic())?)
        }
        // The executables RYVEX links against msvcrt.dll have no unwinder
        // nor C++ library: those are linked with MinGW-w64 (`crate::mingw`).
        (Os::Windows, Arch::X86_64 | Arch::Aarch64) if needs_mingw(m) => Err(ryvex_codegen::Error(
            "a Windows program that unwinds or uses the C++ library is linked with MinGW-w64".into(),
        )),
        (Os::Windows, Arch::X86_64) => ryvex_x64::win64::compile_c_executable(m, &[]).map_err(|e| {
            let microsoft = m.functions.iter().any(|f| f.personality.as_deref() == Some(ryvex_ir::funclets::CXX));
            if microsoft {
                ryvex_codegen::Error(format!(
                    "{e}: a program with the exceptions of the Microsoft C++ library, or the panics of Rust for it, is \
                     built with --object and linked with the libraries of its compiler"
                ))
            } else {
                e
            }
        }),
        (Os::Windows, Arch::Aarch64) => ryvex_a64::windows::compile_c_executable(m, &[]),
        _ => Err(ryvex_codegen::Error(format!("{} is not a target RYVEX generates code for yet", target.name()))),
    }
}

/// Whether a Windows program needs the run-time of MinGW-w64 rather than
/// msvcrt.dll alone: it unwinds (the exceptions of C++, the panics of
/// Rust), or it uses the C++ library. The exceptions of Microsoft are not
/// for it.
fn needs_mingw(m: &ryvex_ir::Module) -> bool {
    use ryvex_ir::funclets::{CXX, SEH};
    let microsoft = |f: &ryvex_ir::Function| matches!(f.personality.as_deref(), Some(CXX | SEH));
    m.functions.iter().any(|f| f.uses_unwind() && !microsoft(f)) || uses_cxx(m)
}

/// Whether a symbol a module does not define is of the C++ runtime: the C++
/// personality, or a function of the C++ library (exceptions, `new` and
/// `delete`, `std`).
fn of_cxx(symbol: &str) -> bool {
    const RUNTIME: [&str; 9] =
        ["__gxx_personality_", "__cxa_", "_ZSt", "_ZNSt", "_ZNKSt", "_Znw", "_Zna", "_Zdl", "_Zda"];
    RUNTIME.iter().any(|p| symbol.starts_with(p))
}

/// Whether a module needs the C++ runtime: it names, without defining it,
/// one of its symbols.
fn uses_cxx(m: &ryvex_ir::Module) -> bool {
    let runtime = |s: &str| of_cxx(s) && !m.defines(s);
    m.functions.iter().any(|f| {
        f.personality.as_deref().is_some_and(runtime)
            || f.insts.iter().any(|i| match &i.inst {
                ryvex_ir::Inst::Call(s, ..)
                | ryvex_ir::Inst::Addr(s)
                | ryvex_ir::Inst::CallAs(_, ryvex_ir::Callee::Symbol(s), ..) => runtime(s),
                _ => false,
            })
    }) || m.data.iter().any(|d| d.relocs.iter().any(|r| runtime(&r.symbol)))
}

/// A function of libatomic the module calls and does not define: the atomic
/// operations the target has no instruction for, as clang calls them.
fn calls_libatomic(m: &ryvex_ir::Module) -> Option<&str> {
    m.functions.iter().flat_map(|f| &f.insts).find_map(|i| match &i.inst {
        ryvex_ir::Inst::Call(s, ..) | ryvex_ir::Inst::Addr(s) if s.starts_with("__atomic_") && !m.defines(s) => {
            Some(s.as_str())
        }
        _ => None,
    })
}

/// The run-time libraries a program is linked with, which choose what links
/// it.
#[derive(Clone, Debug, Default)]
pub(crate) struct Runtime {
    pub cxx: bool,
    pub swift: bool,
    /// A function of libatomic the module calls.
    pub atomic: Option<String>,
}

impl Runtime {
    fn of(m: &ryvex_ir::Module) -> Runtime {
        Runtime {
            cxx: uses_cxx(m),
            swift: m.functions.iter().any(|f| f.uses_swift()),
            atomic: calls_libatomic(m).map(str::to_string),
        }
    }

    /// A symbol the module names and does not define.
    pub fn outside(&mut self, symbol: &str) {
        self.cxx |= of_cxx(symbol);
        if symbol.starts_with("__atomic_") && self.atomic.is_none() {
            self.atomic = Some(symbol.to_string());
        }
    }

    /// What links the program, for the line that ends a build.
    pub fn linker(&self, target: Target) -> &'static str {
        if target.is_android() {
            "the ld.lld of the NDK"
        } else if target.is_freebsd() {
            "ld.lld, with the base system of FreeBSD"
        } else if crate::crosslink::applies(target) {
            "a cross linker"
        } else if self.swift {
            "swiftc"
        } else if self.cxx {
            "c++"
        } else {
            "cc"
        }
    }
}

/// Whether a compiler of this system finds libatomic, which it says by the
/// path of the file; `true` when it cannot be asked.
fn finds_libatomic(cc: &str) -> bool {
    ["libatomic.so", "libatomic.a"].iter().any(|file| {
        let asked = std::process::Command::new(cc)
            .env(crate::driver::LINKING, "1")
            .arg(format!("-print-file-name={file}"))
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output();
        match asked {
            Ok(o) if o.status.success() => Path::new(String::from_utf8_lossy(&o.stdout).trim()).is_file(),
            _ => true,
        }
    })
}

/// [`link_module`], for an executable of fixed address.
pub(crate) fn link_with_cc_flags(
    m: &ryvex_ir::Module,
    target: Target,
    out: &Path,
    object_option: &str,
    extra: &[&str],
) -> Result<(), String> {
    link_module(m, target, Output::Executable, out, object_option, extra)
}

/// Compiles to an object and links it with the system C compiler, as a
/// program from an LLVM front-end expects (libc, libm, its start files); with
/// the C++ compiler (`c++`, or the one `CXX` names) when the module needs
/// the C++ runtime; into an executable of fixed address, one of position or
/// a shared library. For the Linux of another architecture, RYVEX runs the
/// linker itself, with the C library of the target
/// ([`crate::crosslink`]). The object is written in a directory destroyed at
/// the end. `object_option` is the option of the command that writes an
/// object instead, named when this host cannot link for the target; `extra`
/// are more options for the system's compiler. A module that calls libatomic
/// is linked with it (`-latomic`), which is refused, with what is missing,
/// where it is not installed.
fn link_module(
    m: &ryvex_ir::Module,
    target: Target,
    output: Output,
    out: &Path,
    object_option: &str,
    extra: &[&str],
) -> Result<(), String> {
    let compile = || crate::targets::compile_for(m, target, true).map_err(|e| e.0);
    link_object(&Runtime::of(m), target, output, out, object_option, extra, compile)
}

/// Links an object as [`link_module`] does, whoever compiled it; `compile`
/// is called once it is known that this host links for the target.
pub(crate) fn link_object(
    runtime: &Runtime,
    target: Target,
    output: Output,
    out: &Path,
    object_option: &str,
    extra: &[&str],
    compile: impl FnOnce() -> Result<Vec<u8>, String>,
) -> Result<(), String> {
    // Not where the command names the libraries itself.
    let named = extra.iter().any(|o| *o == "-latomic" || o.starts_with("-nostdlib") || *o == "-nodefaultlibs");
    let atomic = runtime.atomic.as_deref().filter(|_| !named);
    let missing = |call: &str, what: &str| {
        format!(
            "the module calls {call} for an atomic operation {} has no instruction for: {what}; install it \
             (libatomic1 and the libraries of GCC in Debian, libatomic in Fedora), or use {object_option} and link \
             the object with a library that has it",
            target.name()
        )
    };
    // Android: the linker of its NDK, with bionic; FreeBSD: ld.lld, with
    // its base system; another architecture of Linux, with its C library (C
    // only: their C++ runtimes are not linked).
    if crate::crosslink::applies(target) {
        if runtime.cxx || runtime.swift {
            let cxx = if target.is_android() {
                "the clang++ of the NDK"
            } else if target.is_freebsd() {
                "the clang++ of FreeBSD"
            } else {
                "a C++ compiler that links for it"
            };
            return Err(format!(
                "the module uses the C++ or Swift runtime, which RYVEX does not link for {}: use {object_option} \
                 and {cxx}",
                target.name()
            ));
        }
        let bytes = compile()?;
        let mut options: Vec<String> = extra.iter().map(|s| s.to_string()).collect();
        if let Some(call) = atomic {
            options.extend(crate::crosslink::atomic_options(target).map_err(|what| missing(call, &what))?);
        }
        return crate::crosslink::link_objects(target, output, &[bytes], &options, out, None);
    }
    let bytes = compile()?;
    // A Swift program needs the Swift runtime and its start files: the
    // Swift compiler links it.
    let (cc, flags): (String, &[&str]) = if runtime.swift {
        if output != Output::Executable {
            return Err(format!(
                "{}: a module of Swift is linked into an executable of fixed address only (use {object_option} and \
                 swiftc)",
                output.flag()
            ));
        }
        (crate::tools::system("SWIFTC", &["swiftc"]), &["-Xclang-linker", "-no-pie", "-lm"])
    } else if runtime.cxx {
        // CXX, unless it is RYVEX (`make CXX="ryvex c++"` puts it there).
        (crate::tools::system("CXX", &["c++", "g++", "clang++"]), &[output.flag(), "-lm"])
    } else {
        // CC, unless it is RYVEX (`make CC="ryvex cc"` puts it there).
        (crate::driver::system_cc(), &[output.flag(), "-lm"])
    };
    let mut flags: Vec<&str> = extra.iter().chain(flags).copied().collect();
    let Some(call) = atomic else { return link_objects(&[bytes], &cc, &flags, out) };
    flags.push("-latomic");
    link_objects(&[bytes], &cc, &flags, out).map_err(|e| {
        // The search of the compiler may know directories it does not say:
        // it is asked once the link failed.
        if finds_libatomic(&cc) { e } else { missing(call, &format!("{cc} does not find libatomic")) }
    })
}

/// Links objects with a compiler of this system (`cc`, `c++`, `swiftc`):
/// they are written in a directory destroyed at the end.
pub(crate) fn link_objects(objects: &[Vec<u8>], cc: &str, flags: &[&str], out: &Path) -> Result<(), String> {
    let _careful = ryvex_cache::interrupt::Careful::new();
    let dir = std::env::temp_dir().join(format!("ryvex-link-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let mut paths = vec![];
    let mut result = Ok(());
    for (i, bytes) in objects.iter().enumerate() {
        let obj = dir.join(if objects.len() == 1 { "module.o".to_string() } else { format!("module{i}.o") });
        if let Err(e) = std::fs::write(&obj, bytes) {
            result = Err(format!("cannot write {}: {e}", obj.display()));
            break;
        }
        paths.push(obj);
    }
    let result = result.and_then(|()| {
        let status = std::process::Command::new(cc)
            .env(crate::driver::LINKING, "1")
            .args(&paths)
            .arg("-o")
            .arg(out)
            .args(flags)
            .stdin(std::process::Stdio::null())
            .status()
            .map_err(|e| format!("cannot run {cc}: {e}"))?;
        if status.success() { Ok(()) } else { Err(format!("{cc} failed to link {}", out.display())) }
    });
    let _ = std::fs::remove_dir_all(&dir);
    result
}

pub(crate) fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

/// What runs of a program gave: the time of each, in milliseconds, from the
/// start of the process to its end; what the last one wrote on stdout, and
/// its status (-1 when a signal ended it).
pub(crate) struct Timed {
    pub times: Vec<f64>,
    pub stdout: Vec<u8>,
    pub code: i64,
}

/// Runs a program `runs` times, one after the other, and times each run:
/// the measure of `ryvex ir bench` and `ryvex ir tune`. `command` makes the
/// command of a run (the executable, or an emulator and the executable).
pub(crate) fn time_runs(command: impl Fn() -> std::process::Command, runs: usize) -> Result<Timed, String> {
    use std::time::Instant;
    let mut timed = Timed { times: vec![], stdout: vec![], code: 0 };
    for _ in 0..runs.max(1) {
        let mut cmd = command();
        cmd.stdin(std::process::Stdio::null());
        let t = Instant::now();
        let out = cmd.output().map_err(|e| e.to_string())?;
        timed.times.push(t.elapsed().as_secs_f64() * 1e3);
        timed.code = out.status.code().unwrap_or(-1) as i64;
        timed.stdout = out.stdout;
    }
    Ok(timed)
}

/// Times each way RYVEX runs a program: the interpreter, the JIT, and a
/// native executable for the architecture of this machine (written in a
/// directory destroyed at the end).
fn bench(file: &str, mut args: Vec<String>) -> Result<ExitCode, String> {
    use std::time::Instant;
    let level = take_level(&mut args, ryvex_opt::Level::O2);
    let link = crate::linkopt::take(&mut args)?;
    let mut runs = 5usize;
    while !args.is_empty() {
        let a = args.remove(0);
        match a.as_str() {
            "--runs" if !args.is_empty() => runs = args.remove(0).parse().map_err(|_| "--runs takes a number")?,
            _ => return Err(format!("unknown option {a}")),
        }
    }
    let runs = runs.max(1);
    // The executables are those of this machine, which runs them.
    let arch = match Target::host() {
        Some(Target { arch, os: Os::Linux, .. }) if arch != Arch::Wasm32 => arch,
        _ => {
            return Err(format!(
                "ryvex ir bench runs Linux executables, and this machine is {} {}",
                std::env::consts::ARCH,
                std::env::consts::OS
            ));
        }
    };
    let t = Instant::now();
    let m = read(file)?;
    let parse_ms = t.elapsed().as_secs_f64() * 1e3;
    let main = m.function("main").ok_or("no function @main")?;
    if !main.params.is_empty() {
        return Err("ryvex ir bench runs a @main without parameters".into());
    }
    let mut rows: Vec<(String, f64, f64, i64)> = vec![];
    let mut alone = m.clone();
    ryvex_codegen::tls::in_one_thread(&mut alone)?;
    let interp: Vec<(f64, i64)> = (0..runs)
        .map(|_| {
            let t = Instant::now();
            let out =
                ryvex_ir::interp::run_in(arch.data_layout(), &alone, "main", &[], u64::MAX).map_err(|e| e.message)?;
            Ok((t.elapsed().as_secs_f64() * 1e3, out.code))
        })
        .collect::<Result<_, String>>()?;
    rows.push(("interpreter".into(), 0.0, median(interp.iter().map(|x| x.0).collect()), interp[0].1));
    let dir =
        ryvex_cache::Ephemeral::create(&ryvex_cache::Home::locate(), "bench", std::time::Duration::from_secs(3600))
            .map_err(|e| e.to_string())?;
    let t = Instant::now();
    let mut opt = m.clone();
    ryvex_opt::optimize_for(&mut opt, level, arch.data_layout());
    let opt_ms = t.elapsed().as_secs_f64() * 1e3;
    let mut levels: Vec<(&ryvex_ir::Module, f64, &str, Option<ryvex_codegen::linkopt::Options>)> =
        if level == ryvex_opt::Level::O0 {
            vec![(&m, 0.0, "-O0", None)]
        } else {
            vec![(&m, 0.0, "-O0", None), (&opt, opt_ms, "", None)]
        };
    // The same executable, through the binary optimizer of the linker.
    if let Some(request) = &link {
        let options = crate::linkopt::options_for(request, &opt, arch.data_layout())?;
        levels.push((&opt, opt_ms, "link-opt", Some(options)));
    }
    for (i, (module, before, name, options)) in levels.into_iter().enumerate() {
        let level_name = format!("{level:?}").replace('O', "-O");
        let name = match name {
            "" => level_name,
            "link-opt" => format!("{level_name} link"),
            _ => name.to_string(),
        };
        let t = Instant::now();
        let compile = || crate::targets::compile(module, arch, false).map_err(|e| e.0);
        let exe = match options {
            Some(options) => {
                let (exe, reports) = ryvex_codegen::linkopt::with(options, compile);
                crate::linkopt::print(&reports);
                exe?
            }
            None => compile()?,
        };
        let compile_ms = before + t.elapsed().as_secs_f64() * 1e3;
        let path = dir.path().join(format!("program{i}"));
        std::fs::write(&path, &exe).map_err(|e| e.to_string())?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        let timed = time_runs(|| std::process::Command::new(&path), runs)
            .map_err(|e| format!("cannot run the executable of {} {}: {e}", arch.name(), path.display()))?;
        rows.push((format!("native {name}"), compile_ms, median(timed.times), timed.code));
    }
    let m = &opt;
    // The JIT runs on x86-64 and on AArch64 Linux; elsewhere its row is left
    // out.
    if main.ret.is_none_or(|t| t.is_int()) && ryvex_jit::host_supported() {
        let t = Instant::now();
        let jit = ryvex_jit::Jit::new(m).map_err(|e| e.0)?;
        let jit_ms = opt_ms + t.elapsed().as_secs_f64() * 1e3;
        // SAFETY: @main takes nothing and returns an integer (or nothing).
        let f: extern "C" fn() -> i64 = unsafe { jit.get("main") }.ok_or("no @main")?;
        let mut times = vec![];
        let mut code = 0;
        for _ in 0..runs {
            let t = Instant::now();
            code = f();
            times.push(t.elapsed().as_secs_f64() * 1e3);
        }
        rows.push((
            format!("JIT {}", format!("{level:?}").replace('O', "-O")),
            jit_ms,
            median(times),
            if main.ret.is_some() { code & 0xff } else { 0 },
        ));
    }
    drop(dir);
    println!("{file}: parsed and verified in {parse_ms:.2} ms, {runs} runs each (median)");
    println!("  {:<16} {:>12} {:>12} {:>8}", "", "compile ms", "run ms", "status");
    for (name, c, r, code) in rows {
        let c = if c == 0.0 { "-".to_string() } else { format!("{c:.2}") };
        println!("  {name:<16} {c:>12} {r:>12.3} {:>8}", code & 0xff);
    }
    Ok(ExitCode::SUCCESS)
}
