//! `ryvex cc`: compiles a C file with RYVEX's own C front-end.

use crate::driver::{self, Input, Line, Source, Stage};
use crate::incremental::{Incremental, Opening};
use ryvex_asm::Machine;
use ryvex_asm::object::Object;
use ryvex_codegen::{Arch, Backend, Os, Target, ld64, pe};
use ryvex_ir::binary::{Reader, Writer};
use ryvex_ir::reuse;
pub(crate) use ryvex_remote::settings::Positioned;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub const USAGE: &str = "\
usage: ryvex cc FILE.c... [-o OUT] [-O0|-O1|-O2] [-c] [--target TARGET] [-I DIR] [-D NAME[=VALUE]] [-U NAME]
                          [--sysroot DIR] [--import NAME.dll:FUNCTION,...] [--cache POLICY] [--explain]
                          [--workers ADDR,ADDR... [--key FILE]]
                          [the options of GCC and clang, below]
       ryvex cc --print-headers DIR [--target TARGET]

  --compiler ryvex|llvm
                   who compiles: ryvex, its own C front-end, which needs no LLVM (where nobody
                   chose), or llvm, clang with the same command line, whose output and exit status
                   are those of the command (RYVEX_CLANG names another than that of the path);
                   weaker, RYVEX_COMPILER, then ryvex compiler use NAME [--for c]. One is never
                   replaced by the other: what RYVEX refuses is an error
  -c               write a relocatable object (FILE.o, FILE.obj for Windows) instead of an executable;
                   with several files, one object for each
  -o OUT           the output (default: a.out, a.exe for Windows, or the object of FILE with -c)
  --target TARGET  x86_64 (default on this host), aarch64, riscv64, loongarch64, ppc64le, ppc64 (ELFv2),
                   mips64el, mips64, s390x, sparc64, i686 (System V i386), riscv32 (ILP32D),
                   armv7 (AAPCS-VFP, hard float): Linux; ppc64-elfv1 (or powerpc64-linux-gnu, as
                   clang reads it: big-endian PowerPC64 with the ELFv1 of glibc, linked by GNU ld);
                   aarch64-macos, x86_64-macos, x86_64-windows, aarch64-windows;
                   x86_64-w64-mingw32, aarch64-w64-mingw32 (or x86_64-pc-windows-gnu,
                   aarch64-pc-windows-gnullvm): Windows, linked with MinGW-w64;
                   aarch64-linux-android, x86_64-linux-android, riscv64-linux-android,
                   armv7a-linux-androideabi (armeabi-v7a: the floats of the calls in the integer
                   registers, softfp), i686-linux-android, with the API level as clang reads it
                   (aarch64-linux-android21): Android;
                   x86_64-unknown-freebsd, aarch64-unknown-freebsd, riscv64-unknown-freebsd,
                   with the version of the release as clang reads it
                   (x86_64-unknown-freebsd15.1): FreeBSD
  --sysroot DIR    the headers of the target's C library are in DIR/usr/include, not those of RYVEX;
                   for FreeBSD, DIR is its base system, whose libraries the program is linked with
  --import ...     Windows: the functions named are taken from that library
  --mingw ROOT     Windows: link with the toolchain of MinGW-w64 under ROOT (below)
  --print-headers DIR
                   write the headers RYVEX has for the target in DIR, and nothing else
  --cache POLICY   what the build keeps for the next ones, instead of RYVEX_CACHE: ephemeral (the
                   default: nothing outlives the command), off, a lifetime of 7d at most (ttl=2h),
                   or session (until this terminal session ends)
  --workers ADDR,ADDR...
                   have the objects made by workers on other machines (ryvex worker --help),
                   as RYVEX_WORKERS does for the commands of a make
  --explain        say what changed since the last build of the file (sources, options of the
                   preprocessor), which functions are compiled again and why, then what was
                   reused (RYVEX_EXPLAIN=1 asks it of every command)
  --link-opt, --gc-sections, --icf, --order ORDER, --order-file FILE, --emit-relocs, -Wl,...
                   the binary optimizer of RYVEX's static linker (ryvex cc --help)

Several C files make one program, linked by the C compiler of this system
for its own architecture (by RYVEX for the Linux of another, below), or with
-c one object each.

Incremental builds: with a lifetime or a session, the store of RYVEX_HOME
keeps what the front-end makes of each translation unit (under the key of
its preprocessed tokens and the target: an edit of a comment changes
nothing), its object, which a build that asks the same takes whole (but with
--explain), the work of the optimizer on each function and the machine code
of each function (every target: the ELF ones of 64 and 32 bits, macOS,
Windows), with what -g tells of it. An edit of one function compiles that
function again (and those it is inlined into); every object and executable
is the same, byte for byte, as a clean build. `ryvex clean` destroys the
store.

Linux: the headers are those of the system's C library: for a target that is
not the host, those of RYVEX_CROSS_ROOT when it has them (usr/TRIPLE/include,
usr/include/TRIPLE), else those installed for it under /usr, else the host's.
A program that uses nothing from it becomes a
static executable written by RYVEX alone; one that uses it is linked by the
system C compiler for the architecture of the host, and for another by
ld.lld (the ld of the binutils of the target for SPARC64 and ELFv1, which
ld.lld does not link) with the C library, the start files and libgcc of the
target under the root of its system: RYVEX_CROSS_ROOT (else /), laid out as
Debian's cross packages install them. -shared, -pie, -fPIC and -fPIE work on
every architecture of Linux (position-independent code). `long double` is
the binary128 of IEEE 754 on RISC-V 64, LoongArch64, MIPS64, SPARC64, AArch64,
RISC-V 32 and s390x, as there in C (its arithmetic calls libgcc, or the C
library on SPARC64; computed by the instructions of the processor on s390x),
the 80-bit extended type of x87 on x86-64 and i686 (16 bytes, 12 on i686;
computed by x87 instructions, returned in st0), and the `double` of the
machine elsewhere.
Android (AArch64, x86-64, RISC-V 64): ELF objects of position-independent
code; the headers of bionic and the libraries are those of the NDK that
ANDROID_NDK_ROOT names (else ANDROID_NDK_HOME), whose ld.lld links an
executable of position against libc.so (loaded by /system/bin/linker64), or
with -static against libc.a, with the start files of the API level of the
target (the oldest of the NDK when it names none) and the compiler's
library of the NDK (libclang_rt.builtins), as its clang links them. As
there in C, `long double` is the binary128 of IEEE 754 on all three, on
x86-64 too (whole in a register of SSE), `__ANDROID__` is defined, with
`__ANDROID_API__` when the target names its API level, and
`_Thread_local` is emulated below API level 29 (`__emutls_get_address`),
and from it on is the TLS of ELF (`.tdata`, `.tbss`), in the models clang
chooses: local-exec or initial-exec in an executable, TLSDESC (AArch64,
RISC-V 64) or `__tls_get_addr` (x86-64, ARMv7; `___tls_get_addr` on
i686) in a shared library (-fPIC).
FreeBSD (x86-64, AArch64, RISC-V 64): ELF objects marked for FreeBSD
(ELFOSABI_FREEBSD), with the conventions and the code of Linux there; the
headers and the libraries are those of the base system of the target
(--sysroot, else RYVEX_FREEBSD_SYSROOT: a directory with the files of
base.txz, or with one such directory for each architecture, named amd64,
aarch64 and riscv64), whose start files, C library and libgcc (compiler-rt)
ld.lld links the program with, as the clang of FreeBSD does: an executable
loaded by /libexec/ld-elf.so.1, or with -static one that needs nothing. As
there in C, `long double` is the 80-bit type of x87 on x86-64 and the
binary128 of IEEE 754 on the others, `__FreeBSD__` is the major version of
the target (8 when it names none, as with clang), `errno` is read through
`__error()` as its headers say, and `_Thread_local` is as on Linux.
macOS: Mach-O objects; executables are linked with libSystem by ld64.lld.
Windows (x86-64 and ARM64): COFF objects; executables (PE32+) are linked by
RYVEX, the C library imported from msvcrt.dll. For the triples of MinGW-w64
(x86_64-w64-mingw32, aarch64-w64-mingw32, x86_64-pc-windows-gnu...), or with
--mingw ROOT, RYVEX links them with the run-time of a toolchain of MinGW-w64,
as clang -static does: crt2.o, crtbegin.o, the objects of the C files and
of the command, its archives and libraries (-lNAME, -LDIR), libmingw32, libgcc
and libgcc_eh (GCC's MinGW-w64) or compiler-rt and libunwind (LLVM's),
libmoldname, libmingwex, libmsvcrt, the import libraries of advapi32,
shell32, user32 and kernel32, crtend.o (-nostdlib, -nostartfiles and
-nodefaultlibs leave them out; -Wl,--stack,SIZE and -Wl,-e,SYMBOL are read).
The toolchain is under the root --mingw names, else $RYVEX_CROSS_ROOT/usr,
else /usr (in ROOT/TRIPLE/lib or ROOT/lib, GCC's files in
ROOT/lib/gcc/TRIPLE/VERSION). The C files are compiled as for x86_64-windows,
with the headers of RYVEX (a long double of 64 bits).
`_Thread_local` gives each thread its own variable on every target:
that of ELF on Linux, that of the system on
macOS and on Windows, whose executables get the directory of .tls.
The headers of the C library of macOS and of Windows are part of RYVEX:
those of C17 (<stdio.h>, <stdlib.h>, <string.h>, <math.h>, <setjmp.h>,
<wchar.h>...) but <threads.h> and <uchar.h>, and none of the system itself
(<windows.h>, <unistd.h>). For Windows they declare what msvcrt.dll has and
define the functions of C99 it lacks that C can express (snprintf, strtoll,
round, log2..., and those of <complex.h>, but the trigonometric and hyperbolic
ones, which are in the libraries of MinGW-w64 alone: a program that calls them
is linked with --mingw ROOT or for the triples of MinGW-w64, and refused
without); fma, erf, lgamma, tgamma and vscanf are missing, and its printf does
not read %zu or %lld on old versions of Windows (%Iu and %I64d are read by
all).";

/// `NAME.dll:f,g`: a library and the functions a program takes from it.
pub(crate) fn import(spec: &str) -> Result<(String, Vec<String>), String> {
    let (dll, functions) =
        spec.split_once(':').ok_or_else(|| format!("--import {spec}: NAME.dll:FUNCTION,... expected"))?;
    let functions: Vec<String> = functions.split(',').filter(|f| !f.is_empty()).map(str::to_string).collect();
    if dll.is_empty() || functions.is_empty() {
        return Err(format!("--import {spec}: NAME.dll:FUNCTION,... expected"));
    }
    Ok((dll.to_string(), functions))
}

/// The object or the executable of a C module for macOS or Windows.
pub(crate) fn compile_for(
    c: &ryvex_c::Compiled,
    target: Target,
    object: bool,
    imports: &[(String, Vec<String>)],
) -> ryvex_codegen::Result<Vec<u8>> {
    let m = &c.module;
    if !object && m.function("main").is_none() {
        return Err(ryvex_codegen::Error("no main function".into()));
    }
    match (target.os, target.arch) {
        (Os::Macos, Arch::Aarch64 | Arch::X86_64) => {
            let obj = if target.arch == Arch::Aarch64 {
                // Which arguments of a call are variable is not in the IR.
                let mut variadic = ryvex_a64::darwin::Variadic::new();
                for (name, named) in &c.variadic {
                    variadic.add(name, *named);
                }
                ryvex_a64::darwin::compile(m, &variadic)?
            } else {
                ryvex_x64::X64.compile_for(m, Os::Macos)?
            };
            let bytes = ryvex_codegen::write_object(&obj)?;
            if object { Ok(bytes) } else { ld64::link_executable(target.arch, &[bytes]) }
        }
        (Os::Windows, Arch::X86_64) if object => {
            ryvex_codegen::write_object(&ryvex_x64::X64.compile_for(m, Os::Windows)?)
        }
        (Os::Windows, Arch::Aarch64) if object => {
            ryvex_codegen::write_object(&ryvex_a64::windows::compile(m, &ryvex_a64::windows::variadic())?)
        }
        (Os::Windows, Arch::X86_64 | Arch::Aarch64) => {
            let names: Vec<Vec<&str>> = imports.iter().map(|(_, f)| f.iter().map(String::as_str).collect()).collect();
            let libraries: Vec<pe::Dll> =
                imports.iter().zip(&names).map(|((name, _), functions)| pe::Dll { name, functions }).collect();
            if target.arch == Arch::Aarch64 {
                ryvex_a64::windows::compile_c_executable(m, &libraries)
            } else {
                ryvex_x64::win64::compile_c_executable(m, &libraries)
            }
        }
        _ => Err(ryvex_codegen::Error(format!("ryvex cc does not compile for {} yet", target.name()))),
    }
}

/// Writes the headers RYVEX has for a system in a directory: those any C
/// compiler needs for it, which another compiler can read too.
fn print_headers(dir: &std::path::Path, os: Os) -> Result<(), String> {
    for (name, text) in ryvex_c::builtin_headers(os) {
        let path = dir.join(name);
        let written = std::fs::create_dir_all(path.parent().unwrap_or(dir)).and_then(|()| std::fs::write(&path, text));
        written.map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    Ok(())
}

/// `ryvex cc`, by the compiler the user chooses ([`crate::compiler`]): the C
/// front-end of RYVEX, or clang with the same command line.
pub fn command(mut args: Vec<String>) -> Result<ExitCode, String> {
    use crate::compiler::{self, Choice, Language};
    if std::env::var_os(driver::LINKING).is_some() {
        return Err("the system C compiler RYVEX links with is RYVEX itself (a cc of the path, or CC): \
                    name the system's in RYVEX_SYSTEM_CC (gcc, clang)"
            .into());
    }
    let given = compiler::take_option(&mut args)?;
    let selected = compiler::choose(&ryvex_cache::Home::locate(), Language::C, given)?;
    let help = given.is_none() && args.iter().any(|a| a == "--help");
    if selected.choice == Choice::Llvm && !help {
        return crate::cxx::by_llvm("ryvex cc", crate::tools::Tool::Clang, selected.origin, args);
    }
    by_ryvex(args).map_err(|e| if e.starts_with("no input files") { e } else { format!("{e}\n{}", llvm_instead()) })
}

/// The protection of the code of a module ([`ryvex_codegen::branch_protection`])
/// until the value is dropped: that of the command, but for the second stack
/// of the addresses to return to, which `__builtin_longjmp` does not go back
/// in.
pub fn protected(
    protection: ryvex_codegen::branch_protection::Protection,
    m: &ryvex_ir::Module,
) -> ryvex_codegen::branch_protection::Scope {
    let jumps = |f: &ryvex_ir::Function| {
        let mut insts = f.blocks.iter().flat_map(|b| &b.insts);
        insts.any(|&v| matches!(f.inst(v), ryvex_ir::Inst::Call(name, ..) if name == ryvex_ir::LONGJMP))
    };
    let stack = protection.stack && !m.functions.iter().any(jumps);
    ryvex_codegen::branch_protection::scoped(ryvex_codegen::branch_protection::Protection { stack, ..protection })
}

/// `-save-temps` (or `=cwd`), `-save-temps=obj`: takes the option from the
/// command, and writes first, for each C file, what the compilation goes
/// through, as clang names it: `FILE.i`, the text after the preprocessor,
/// `FILE.s`, the assembly, and where a program is linked `FILE.o`; in the
/// directory of the command, or in that of its output.
fn save_temps(args: &mut Vec<String>) -> Result<(), String> {
    let mut place = None;
    args.retain(|a| {
        match a.as_str() {
            "-save-temps" | "--save-temps" | "-save-temps=cwd" | "--save-temps=cwd" => place = Some(false),
            "-save-temps=obj" | "--save-temps=obj" => place = Some(true),
            _ => return true,
        }
        false
    });
    let Some(by_object) = place else { return Ok(()) };
    let line = driver::parse(args.clone())?;
    if line.query.is_some() || line.help || line.stage < Stage::Object || line.deps.as_ref().is_some_and(|d| d.only) {
        return Ok(());
    }
    let place = if by_object { line.out.as_deref().and_then(Path::parent) } else { None };
    let files: Vec<&Path> = line
        .sources()
        .filter_map(|s| match s {
            Source::File(path) => Some(path.as_path()),
            _ => None,
        })
        .collect();
    // The command without its files, its output and its rules of make.
    let mut common = vec![];
    let mut words = args.iter();
    while let Some(a) = words.next() {
        match a.as_str() {
            "-o" | "-MF" | "-MT" | "-MQ" => _ = words.next(),
            "-MD" | "-MMD" | "-MP" | "-c" => {}
            _ if ["-o", "-MF", "-MT", "-MQ", "-Wp,-M"].iter().any(|p| a.starts_with(p)) => {}
            _ if files.iter().any(|f| f.as_os_str() == a.as_str()) => {}
            _ => common.push(a.clone()),
        }
    }
    let stages = [("-E", "i"), ("-S", "s"), ("-c", "o")];
    let stages = &stages[..if line.stage == Stage::Link { 3 } else { 2 }];
    for file in files {
        let name = file.file_stem().unwrap_or(file.as_os_str());
        for (stage, extension) in stages {
            let out = place.unwrap_or(Path::new("")).join(name).with_extension(extension);
            let mut step = common.clone();
            step.extend([stage.to_string(), file.display().to_string(), "-o".into(), out.display().to_string()]);
            // Its errors are told by the compilation itself.
            if by_ryvex(step)? != ExitCode::SUCCESS {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Prints the errors of a file. Where RYVEX lacks what the file uses, rather
/// than the file being wrong, a line says how clang compiles it.
fn failed(errors: &dyn std::fmt::Display) -> Result<ExitCode, String> {
    let errors = errors.to_string();
    eprintln!("{errors}");
    if errors.contains("not support") {
        eprintln!("{}", llvm_instead());
    }
    Ok(ExitCode::from(1))
}

fn llvm_instead() -> String {
    crate::compiler::with_llvm("ryvex cc --compiler llvm ...", crate::compiler::Language::C)
}

fn by_ryvex(args: Vec<String>) -> Result<ExitCode, String> {
    let mut args = driver::expand_response_files(args)?;
    save_temps(&mut args)?;
    let link = crate::linkopt::take(&mut args)?;
    let explain = crate::incremental::take_explain(&mut args);
    let policy = crate::incremental::take_policy(&mut args)?;
    let workers = crate::dist::take_unit_options(&mut args, explain)?;
    let mut line = driver::parse(args)?;
    if line.help {
        println!("{USAGE}\n\n{}\n\n{}", driver::HELP, crate::linkopt::HELP);
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(query) = &line.query {
        return driver::answer(query, &line);
    }
    // What the tests of -fsanitize= call: an object of the program, or in its
    // module, where RYVEX links it alone.
    let with_tests = line.stage == Stage::Link && line.opts.sanitize.speaks();
    let alone = matches!(line.opts.os, Os::Windows | Os::Macos) && !line.mingw;
    let without = |a| matches!(a, "-nostdlib" | "-nodefaultlibs" | "-r");
    let of_file = |i: &Input| matches!(i, Input::C(_)) || matches!(i, Input::Link(a) if !a.starts_with('-'));
    if with_tests && !alone && line.inputs.iter().any(of_file) && !line.link_args().any(without) {
        line.inputs.push(Input::C(Source::Tests));
    }
    // What the units are told of it; where it is refused, below.
    line.opts.position = position_model(&line, line.opts.target()).unwrap_or_default();
    let opts = &line.opts;
    if let Some(dir) = &line.headers {
        return print_headers(dir, opts.os).map(|()| ExitCode::SUCCESS);
    }
    let target = opts.target();
    if line.verbose {
        eprintln!("{}\nTarget: {}", driver::version_line(), driver::triple(target));
    }
    let sources: Vec<&Source> = line.sources().collect();
    let link_args: Vec<&str> = line.link_args().collect();
    if sources.is_empty() {
        // `-Wl,--version` alone: which linker, asks a build (that of GHC).
        let asks = |a: &&str| {
            let words = a.strip_prefix("-Wl,").unwrap_or_default().split(',');
            words.into_iter().any(|w| matches!(w, "--version" | "-v" | "-V" | "--help"))
        };
        let files = link_args.iter().any(|a| !a.starts_with('-'));
        if line.stage == Stage::Link && (files || link_args.iter().any(asks)) {
            // Objects and archives only: the system C compiler links them.
            return link_system(&line, &[], &link).map(|()| ExitCode::SUCCESS);
        }
        if line.verbose {
            return Ok(ExitCode::SUCCESS);
        }
        return Err(format!("no input files\n{USAGE}"));
    }
    if !line.imports.is_empty() && (target.os != Os::Windows || line.stage != Stage::Link) {
        return Err("--import is for the executables of Windows".into());
    }
    if !line.imports.is_empty() && line.mingw {
        return Err("--import is for the executables RYVEX links against msvcrt.dll: with MinGW-w64, name the \
                    import library of the DLL (-lNAME)"
            .into());
    }
    // The extensions of x86-64 the code may use (-msse4.1, -mavx, -march=),
    // and the macros of clang for them.
    let _cpu = ryvex_codegen::cpu::scoped(match target.arch {
        // Every call of C gives its integers of 32 bits extended there.
        Arch::Riscv64 | Arch::Loongarch64 | Arch::Mips64 | Arch::Mips64el => {
            line.cpu.with(ryvex_codegen::cpu::Features::EXTENDED_WORDS)
        }
        _ => line.cpu,
    });
    // The version of 32-bit ARM, its unit of floats and their convention
    // (the triple, -march=, -mcpu=, -mfpu=, -mfloat-abi=), and the macros
    // of clang for them.
    let _arm = ryvex_codegen::arm::scoped(line.arm);
    if line.stage == Stage::Preprocess || line.deps.as_ref().is_some_and(|d| d.only) {
        return preprocess(&line, &sources);
    }
    if sources.len() > 1 && line.stage == Stage::Object && line.out.is_some() {
        return Err("-o names one object: with -c, one C file (each of several gets FILE.o)".into());
    }
    if sources.len() > 1 && line.stage == Stage::Assembly && line.out.as_deref().is_some_and(|o| o != Path::new("-")) {
        return Err("-o names one listing: with -S, one C file (each of several gets FILE.s)".into());
    }
    // A program of several files, or with other objects, libraries or
    // options of the linker, is linked by the system C compiler; so are
    // shared libraries and executables of position.
    // So are those of MinGW-w64, by RYVEX with its run-time.
    let assembly = sources.iter().any(|s| matches!(s, Source::Assembly { .. }));
    let mut system_link = line.stage == Stage::Link
        && (assembly
            || sources.len() > 1
            || !link_args.is_empty()
            || line.output != driver::Output::Executable
            || line.mingw);
    let model = position_model(&line, target)?;
    let can_link = || {
        if line.mingw {
            return Ok(());
        }
        if link.as_ref().is_some_and(|r| r.direct) {
            crate::linkopt::refuse(&link, "the C files of a program are linked by the system C compiler")?;
        }
        let host = target.os == Os::Linux && Some(opts.arch) == Arch::host() && Os::host() == Some(Os::Linux);
        if !host && !crate::crosslink::applies(target) {
            return Err(format!(
                "a program of several files, or with objects and libraries, is linked by the C compiler of this \
                 system, for its own architecture: for {}, compile each file with -c and link the objects",
                target.name()
            ));
        }
        Ok(())
    };
    if system_link {
        can_link()?;
    }
    // -g: the objects get the lines and the variables of the sources, where
    // the backend tells where they are.
    let debug = line.debug && ryvex_debug::marks::supported(target);
    if debug
        && line.stage == Stage::Link
        && (Some(opts.arch) != Arch::host() || Os::host() != Some(Os::Linux))
        && !crate::crosslink::applies(target)
    {
        return Err(format!(
            "-g: the executable is linked by the C compiler of this system, for its own architecture: for {}, \
             compile with -c and link the object",
            target.name()
        ));
    }
    // The layout of the code of x86-64 at this level: from -O1 on, the
    // loops aligned and the cold blocks last; at -O0 the code as it comes
    // (RYVEX_ALIGN chooses otherwise, `branches` keeping the jumps off the
    // boundaries of 32 bytes).
    let _layout = ryvex_codegen::layout::scoped(ryvex_codegen::layout::for_build(opts.opt as u8)?);
    // The stack realigned by every function of i686 (-mstackrealign).
    let _realign = ryvex_codegen::realign::scoped(line.stack_realign);
    // rbp as the frame pointer of x86-64 (-fno-omit-frame-pointer, -O0).
    let _frame = ryvex_codegen::frame_pointer::scoped(line.keeps_frame_pointer());
    let _zone = ryvex_codegen::red_zone::scoped(line.red_zone);
    let _probes = ryvex_codegen::stack_probes::scoped(line.stack_probes);
    let _zeros = ryvex_codegen::zero_regs::scoped(line.zero_regs);
    let _protection = ryvex_codegen::branch_protection::scoped(line.protection);
    let _tables = ryvex_codegen::switches::scoped(line.jump_tables);
    let _unwinding = ryvex_codegen::unwind::scoped(line.unwinds());
    let _barriers = ryvex_codegen::speculation::scoped(line.speculation);
    // The stack of x86-64 aligned to 8 only (-mpreferred-stack-boundary=3).
    let _stack = ryvex_codegen::overalign::scoped(line.stack_align);
    // Thumb-2 for ARMv7 (-mthumb).
    let _thumb = ryvex_codegen::thumb::scoped(line.thumb);
    // What the build optimizes for, in the build attributes of ARMv7: on
    // Linux, as clang writes it, not for Android.
    let _goal = ryvex_codegen::opt_goal::scoped((!target.is_android()).then_some(line.opt_goal));
    if line.stage == Stage::Assembly {
        ryvex_codegen::listing::keep_strings();
    }
    let last = sources.len() - 1;
    // The objects of the C files of a program the system links.
    let mut objects = vec![];
    let tests = tests_options(opts);
    for (i, source) in sources.iter().enumerate() {
        let opts = if matches!(source, Source::Tests) { &tests } else { opts };
        if let Source::Assembly { text, preprocessed } = source {
            let mut files = vec![];
            let object = match assemble(&line, text, *preprocessed, &mut files) {
                Ok(o) => o,
                Err(diags) => {
                    return failed(&diags);
                }
            };
            let mut rule_target = PathBuf::from(format!("{}.o", source.stem()));
            match line.stage {
                Stage::Link => objects.push(object),
                Stage::Object => {
                    let out = line.out.clone().unwrap_or(rule_target);
                    std::fs::write(&out, object).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
                    rule_target = out;
                }
                _ => {}
            }
            write_rule(&line, source, &rule_target, &files, sources.len() == 1)?;
            continue;
        }
        let name = source.name();
        let mut files = vec![];
        let pre = match preprocessed(source, opts, &mut files) {
            Ok(pre) => pre,
            Err(diags) => {
                return failed(&diags);
            }
        };
        let build = crate::incremental::build("cc", &name, target, opts.opt);
        let opening = Opening { explain, summary: false, sweep: i == last, ..Opening::default() };
        let mut incremental = Incremental::open(build, policy, opening);
        // An object is that of an earlier build of the same unit, kept whole
        // (but when the build is to say what each function becomes), or it
        // is made by a worker, if one is free or holds it. What RYVEX links
        // itself, without the C library, is made here.
        let object_alone = line.stage == Stage::Object && !link.as_ref().is_some_and(|r| r.direct);
        let mut whole = None;
        let keeps = incremental.keeps() && !explain && !with_tests;
        if (keeps || workers.is_some()) && (object_alone || system_link) {
            let model = unit_model(model, target, &line, true);
            let position = ryvex_codegen::pic::Position {
                tls: line.tls,
                whole: line.kernel,
                ..ryvex_codegen::pic::Position::new(model, [])
            };
            let _position = Positioned::new(for_the_system(position, target));
            let asked = crate::unit::Asked {
                debug: debug.then(crate::cdebug::directory),
                linked: system_link,
                hidden: line.hidden_by_default,
            };
            whole = if keeps { crate::unit::key_of_object(&pre, opts, &asked) } else { None };
            let held = whole.as_ref().and_then(|key| incremental.kept(OBJECT, &[key.as_bytes()]));
            let found = held.is_some();
            let object = match (held, &workers) {
                (Some(object), _) => Some(object),
                (None, Some(workers)) => match crate::unit::make_c(workers, &pre, opts, &asked, &name) {
                    Some(made) => Some(joined(assemble_part(&line, &made.assembly, &name)?, made.object, &name)?),
                    None => None,
                },
                (None, None) => None,
            };
            if let Some(object) = object {
                let mut rule_target = PathBuf::from(object_name(source, target));
                if system_link {
                    objects.push(object);
                } else {
                    rule_target = line.out.clone().unwrap_or(rule_target);
                    std::fs::write(&rule_target, object)
                        .map_err(|e| format!("cannot write {}: {e}", rule_target.display()))?;
                }
                write_rule(&line, source, &rule_target, &files, sources.len() == 1)?;
                if found {
                    incremental.finish_whole();
                }
                continue;
            }
        }
        let mut said = vec![];
        let front = front_end(pre, source, opts, &mut incremental, &mut said, debug);
        let (mut compiled, key, info) = match front {
            Ok(c) => c,
            Err(diags) => {
                return failed(&diags);
            }
        };
        for warning in &compiled.warnings {
            eprintln!("{warning}");
        }
        // The next builds have the same to say of it: nothing.
        let whole = whole.filter(|_| compiled.warnings.is_empty() && !compiled.unsaid);
        let mut key = key;
        if with_tests && alone {
            let runtime = ryvex_c::preprocess_unit_str("<tests>", ryvex_c::sanitize::RUNTIME, &tests);
            match runtime.and_then(ryvex_c::lower) {
                Ok(runtime) => ryvex_c::sanitize::join(&mut compiled.module, runtime.module),
                Err(diags) => return failed(&diags),
            }
            key = None;
        }
        if let Some(key) = &key {
            incremental.unit(&[key]);
        }
        incremental.predict(&compiled.module);
        for line in said {
            eprintln!("  {line}");
        }
        // The assembly of the unit, out of its functions.
        let part = match assemble_part(&line, &compiled.assembly, &name) {
            Ok(part) => part,
            Err(e) => {
                return failed(&e);
            }
        };
        if part.is_some() && line.stage == Stage::Link && !system_link {
            can_link()?;
            system_link = true;
        }
        let stem = source.stem();
        let object_name = object_name(source, target);
        let mut rule_target = PathBuf::from(&object_name);
        if line.stage == Stage::Syntax {
            // Checked: nothing is written.
        } else if line.precompiles {
            let out = line.out.clone().unwrap_or_else(|| PathBuf::from(format!("{name}.gch")));
            write_text(&out, "A mark of RYVEX: this header is read where it is included.\n")?;
            rule_target = out;
        } else if line.stage == Stage::Assembly {
            if let Err(e) = optimize(&mut compiled, key.as_deref(), opts, &mut incremental) {
                return failed(&e);
            }
            let out = line.out.clone().unwrap_or_else(|| PathBuf::from(format!("{stem}.s")));
            if part.is_some() && line.emit_ir {
                return Err(format!(
                    "{name}: -emit-ir of a unit with asm out of the functions, which is not in the IR"
                ));
            }
            if target.os.elf() && ryvex_codegen::listing::assembles(target.arch) && !line.emit_ir {
                // The object `-c` writes, in assembly.
                let debug = info.as_ref().map(|i| (i, opts.opt != ryvex_opt::Level::O0));
                let with_libc = part.is_some() || !ryvex_c::is_freestanding(&compiled.module);
                hide_by_assembly(&mut compiled, target);
                let position = ryvex_codegen::pic::Position {
                    tls: line.tls,
                    whole: line.kernel,
                    ..ryvex_codegen::pic::Position::new(
                        unit_model(model, target, &line, with_libc),
                        compiled.hidden(line.hidden_by_default),
                    )
                };
                let _position = Positioned::new(for_the_system(position, target));
                let object = joined(part, object_of(&compiled, target, Some(&incremental), debug)?, &name)?;
                write_assembly(&out, &name, &object, target, opts.opt)?;
            } else {
                write_listing(&out, &name, &compiled.module, target, opts.opt)?;
            }
            rule_target = out;
        } else {
            if let Err(e) = optimize(&mut compiled, key.as_deref(), opts, &mut incremental) {
                return failed(&e);
            }
            let debug = info.as_ref().map(|i| (i, opts.opt != ryvex_opt::Level::O0));
            // Position-independent code, and the symbols hidden, for the
            // objects of Linux.
            hide_by_assembly(&mut compiled, target);
            let with_libc = system_link || part.is_some() || !ryvex_c::is_freestanding(&compiled.module);
            let position = ryvex_codegen::pic::Position {
                tls: line.tls,
                whole: line.kernel,
                ..ryvex_codegen::pic::Position::new(
                    unit_model(model, target, &line, with_libc),
                    compiled.hidden(line.hidden_by_default),
                )
            };
            let _position = Positioned::new(for_the_system(position, target));
            if system_link {
                let whole = whole.filter(|_| part.is_none());
                let object = joined(part, object_of(&compiled, target, Some(&incremental), debug)?, &name)?;
                if let Some(key) = whole {
                    incremental.keep(OBJECT, &[key.as_bytes()], &object, &name);
                }
                objects.push(object);
            } else {
                let object = line.stage == Stage::Object;
                let default = match (object, target.os) {
                    (true, _) => object_name.clone(),
                    (false, Os::Windows) => "a.exe".into(),
                    (false, _) => "a.out".into(),
                };
                let out = line.out.clone().unwrap_or_else(|| PathBuf::from(default));
                if object {
                    rule_target = out.clone();
                }
                if part.is_some() {
                    let bytes = joined(part, object_of(&compiled, target, Some(&incremental), debug)?, &name)?;
                    std::fs::write(&out, bytes).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
                    write_rule(&line, source, &rule_target, &files, sources.len() == 1)?;
                    incremental.finish();
                    continue;
                }
                let unit = Unit {
                    file: &name,
                    compiled: &compiled,
                    target,
                    object,
                    imports: &line.imports,
                    link: &link,
                    debug,
                    sysroot: line.sysroot.as_deref(),
                };
                unit.write(&out, &incremental)?;
                if let Some(key) = whole
                    && out.is_file()
                {
                    let object = std::fs::read(&out).map_err(|e| format!("cannot read {}: {e}", out.display()))?;
                    incremental.keep(OBJECT, &[key.as_bytes()], &object, &name);
                }
            }
        }
        write_rule(&line, source, &rule_target, &files, sources.len() == 1)?;
        incremental.finish();
    }
    if system_link {
        link_system(&line, &objects, &link)?;
    }
    Ok(ExitCode::SUCCESS)
}

/// What `-S` writes for a unit of Linux, FreeBSD or Android (ELF): the
/// object `-c` writes, in the directives of the GNU assembler
/// ([`ryvex_codegen::listing`]), which clang assembles into the same
/// object. `-o -` writes it to the standard output.
fn write_assembly(
    out: &Path,
    file: &str,
    object: &[u8],
    target: Target,
    level: ryvex_opt::Level,
) -> Result<(), String> {
    let title = format!(
        "{file}, for {} at -O{}: the object RYVEX writes for it (ryvex cc -c),\n\
         in the directives of the GNU assembler (clang -c assembles it).",
        driver::triple(target),
        level as u8,
    );
    let text = ryvex_codegen::listing::assembly(object, &title).map_err(|e| format!("{file}: -S: {e}"))?;
    write_text(out, &text)
}

fn write_text(out: &Path, text: &str) -> Result<(), String> {
    if out == Path::new("-") {
        use std::io::Write;
        return std::io::stdout().write_all(text.as_bytes()).map_err(|e| format!("cannot write the output: {e}"));
    }
    std::fs::write(out, text).map_err(|e| format!("cannot write {}: {e}", out.display()))
}

/// What `-S` writes for a unit of the other targets (macOS and Windows,
/// whose objects are not of ELF, and 64-bit MIPS, whose relocations of code
/// the `.reloc` of clang does not name), and for every target with
/// `-emit-ir`: the text of the module of the IR, optimized, which the
/// backend of the target compiles as it is (`ryvex ir check|run|build`
/// read it), after comments that say so. `-o -` writes it to the standard
/// output.
fn write_listing(
    out: &Path,
    file: &str,
    module: &ryvex_ir::Module,
    target: Target,
    level: ryvex_opt::Level,
) -> Result<(), String> {
    let mut module = module.clone();
    module.functions = module.functions.iter().map(|f| f.without_debug().0).collect();
    let text = format!(
        "; {file}, for {} at -O{}: the module of RYVEX's IR its backend compiles.\n\
         ; RYVEX writes machine code without assembly: this listing is IR, not\n\
         ; assembly (ryvex ir check, run and build read it).\n\n{module}",
        driver::triple(target),
        level as u8,
    );
    write_text(out, &text)
}

/// Links a program of MinGW-w64 by RYVEX ([`crate::mingw`]): the objects
/// of the C files where the files were on the command line, the other
/// objects, archives, libraries and options of the linker where they were,
/// with the run-time of the toolchain.
fn link_mingw(line: &Line, objects: &[Vec<u8>], link: &Option<crate::linkopt::Request>) -> Result<(), String> {
    crate::linkopt::refuse(link, "the programs of MinGW-w64 are linked by RYVEX's linker of PE")?;
    let mut pieces = vec![];
    let mut objects = objects.iter();
    for input in &line.inputs {
        pieces.push(match input {
            Input::C(source) => {
                let bytes = objects.next().ok_or("internal error: an object is missing")?.clone();
                crate::mingw::Piece::Object { name: format!("{}.obj", source.stem()), bytes }
            }
            Input::Link(a) => crate::mingw::Piece::Arg(a.clone()),
        });
    }
    let out = line.out.clone().unwrap_or_else(|| PathBuf::from("a.exe"));
    let request = crate::mingw::Request {
        arch: line.opts.arch,
        root: line.mingw_root.as_deref(),
        cxx: false,
        out: &out,
        verbose: line.verbose,
    };
    crate::mingw::link(&request, pieces).map(|_| ())
}

/// The options the functions of the tests are compiled with
/// ([`Source::Tests`]): those of the program for its target, without what it
/// says of its own code.
fn tests_options(o: &ryvex_c::Options) -> ryvex_c::Options {
    ryvex_c::Options {
        includes: vec![],
        macros: vec![],
        defines: vec![],
        undefines: vec![],
        sanitize: Default::default(),
        instrument: false,
        fill_locals: None,
        standard: ryvex_c::Standard::C17,
        iso: false,
        regparm: 0,
        opt: o.opt.max(ryvex_opt::Level::O1),
        ..o.clone()
    }
}

/// The files a rule of make names: those of the system too with `-M` and
/// `-MD`, not with `-MM` and `-MMD`.
fn dependencies(line: &Line, deps: &driver::Deps, files: &[(String, PathBuf)]) -> Vec<String> {
    let system = if deps.system { vec![] } else { line.system_dirs() };
    files.iter().filter(|(_, path)| !system.iter().any(|d| path.starts_with(d))).map(|(name, _)| name.clone()).collect()
}

/// Writes the rule of make of a file, if one is asked; `alone` when it is
/// the only one of the command.
fn write_rule(
    line: &Line,
    source: &Source,
    target: &Path,
    files: &[(String, PathBuf)],
    alone: bool,
) -> Result<(), String> {
    let Some(deps) = &line.deps else { return Ok(()) };
    if matches!(source, Source::Tests) {
        return Ok(());
    }
    let rule = driver::rule(deps, &target.display().to_string(), &dependencies(line, deps, files));
    let path = deps_file(deps, line.out.as_deref().filter(|_| alone), &source.stem());
    std::fs::write(&path, rule).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// The machine whose assembly RYVEX reads, for a target.
pub(crate) fn machine(target: Target) -> Option<Machine> {
    Machine::of(target.arch).filter(|_| target.os.elf())
}

/// The options of a file of assembly, for the preprocessor.
fn assembly_options(line: &Line) -> ryvex_c::Options {
    ryvex_c::Options { assembler: true, ..line.opts.clone() }
}

/// The object of a file of assembly. Gives the files read, and what is
/// wrong in them.
fn assemble(
    line: &Line,
    source: &Source,
    preprocessed: bool,
    files: &mut Vec<(String, PathBuf)>,
) -> Result<Vec<u8>, String> {
    let name = source.name();
    let target = line.opts.target();
    let machine = machine(target).ok_or(format!("{name}: RYVEX has no assembler for {}", target.name()))?;
    if line.stage == Stage::Assembly {
        return Err(format!("{name}: -S of a file that is assembly"));
    }
    let text = match source {
        Source::File(p) if preprocessed => {
            let pre = ryvex_c::preprocess_unit(p, &assembly_options(line)).map_err(|d| d.to_string())?;
            *files = unit_files(&pre);
            pre.assembly(true)
        }
        Source::Stdin(t) if preprocessed => {
            let pre = ryvex_c::preprocess_unit_str("<stdin>", t, &assembly_options(line)).map_err(|d| d.to_string())?;
            *files = unit_files(&pre);
            pre.assembly(true)
        }
        Source::File(p) => {
            files.push((name.clone(), p.clone()));
            let bytes = std::fs::read(p).map_err(|e| format!("cannot read {name}: {e}"))?;
            ryvex_asm::file::text(&bytes)
        }
        Source::Stdin(t) => t.clone(),
        Source::Tests => return Err("internal error: the tests are C".into()),
        Source::Assembly { .. } => unreachable!("not in each other"),
    };
    assembled(line, machine, &text, &name, false)?.write().map_err(|e| format!("{name}: {e}"))
}

fn assembled(line: &Line, machine: Machine, text: &str, name: &str, part: bool) -> Result<Object, String> {
    let mut options = ryvex_asm::file::Options { part, ..line.assembler.clone() };
    options.include.extend(line.opts.include_dirs.iter().cloned());
    ryvex_asm::file::assemble(machine, text, name, &options).map_err(faults)
}

fn faults(faults: Vec<ryvex_asm::file::Fault>) -> String {
    let lines: Vec<String> = faults.iter().map(|f| format!("{}:{}: error: {}", f.file, f.line, f.text)).collect();
    lines.join("\n")
}

/// The object of the assembly of a module of LLVM IR, to be [`joined`] to
/// that of the module; `None` when it has none.
pub(crate) fn assemble_module(text: &str, target: Target, name: &str) -> Result<Option<Object>, String> {
    if text.is_empty() {
        return Ok(None);
    }
    let machine = machine(target).ok_or(format!("{name}: RYVEX has no assembler for {}", target.name()))?;
    let options = ryvex_asm::file::Options { part: true, ..Default::default() };
    ryvex_asm::file::assemble(machine, text, &format!("{name}: module asm"), &options).map_err(faults).map(Some)
}

/// The object of the `asm("...")` a C unit has out of its functions.
fn assemble_part(line: &Line, text: &str, name: &str) -> Result<Option<Object>, String> {
    match machine(line.opts.target()) {
        Some(machine) if !text.is_empty() && line.stage != Stage::Syntax => {
            assembled(line, machine, text, name, true).map(Some)
        }
        _ => Ok(None),
    }
}

/// The object of a C unit: its part in assembly first, as if it were written
/// before the functions, and what the compiler made of the rest.
pub(crate) fn joined(part: Option<Object>, object: Vec<u8>, name: &str) -> Result<Vec<u8>, String> {
    let Some(mut part) = part else { return Ok(object) };
    Object::read(&object, part.machine)
        .and_then(|rest| part.join(rest))
        .and_then(|()| part.finish())
        .and_then(|()| part.write())
        .map_err(|e| format!("{name}: {e}"))
}

/// Where `-MD` writes the rule: `-MF`, else the output with `.d`, else the
/// name of the C file with `.d`.
fn deps_file(deps: &driver::Deps, out: Option<&Path>, stem: &str) -> PathBuf {
    match (&deps.file, out) {
        (Some(f), _) => f.clone(),
        (None, Some(out)) => out.with_extension("d"),
        (None, None) => PathBuf::from(format!("{stem}.d")),
    }
}

/// The preprocessor alone (`-E`), or the rules of make alone (`-M`, `-MM`).
fn preprocess(line: &Line, sources: &[&Source]) -> Result<ExitCode, String> {
    let only = line.deps.as_ref().is_some_and(|d| d.only);
    let mut text = String::new();
    for source in sources {
        let (source, opts, assembly) = match source {
            Source::Assembly { text, preprocessed: true } => (&**text, assembly_options(line), true),
            Source::Assembly { .. } => {
                return Err(format!("{}: the preprocessor does not read this file (FILE.S is read)", source.name()));
            }
            _ => (*source, line.opts.clone(), false),
        };
        if line.dump_macros && !only {
            let defined = match source {
                Source::File(p) => ryvex_c::macro_definitions(&source.name(), Some(p), &opts),
                Source::Stdin(t) => ryvex_c::macro_definitions_of("<stdin>", None, t, &opts),
                Source::Tests => unreachable!("of a program linked alone"),
                Source::Assembly { .. } => unreachable!("seen above"),
            };
            match defined {
                Ok(d) => text.push_str(&d),
                Err(diags) => {
                    eprintln!("{diags}");
                    return Ok(ExitCode::from(1));
                }
            }
            continue;
        }
        let pre = match source {
            Source::File(p) => ryvex_c::preprocess_unit(p, &opts),
            Source::Stdin(t) => ryvex_c::preprocess_unit_str("<stdin>", t, &opts),
            Source::Tests => unreachable!("of a program linked alone"),
            Source::Assembly { .. } => unreachable!("seen above"),
        };
        let pre = match pre {
            Ok(p) => p,
            Err(diags) => {
                eprintln!("{diags}");
                return Ok(ExitCode::from(1));
            }
        };
        warn_of_foreign(&pre, &opts);
        if let Some(deps) = &line.deps {
            let files = unit_files(&pre);
            let rule = driver::rule(deps, &format!("{}.o", source.stem()), &dependencies(line, deps, &files));
            if only {
                text.push_str(&rule);
            } else {
                let path = deps_file(deps, line.out.as_deref().filter(|_| sources.len() == 1), &source.stem());
                std::fs::write(&path, rule).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
            }
        }
        if !only {
            text.push_str(&if assembly { pre.assembly(line.markers) } else { pre.text(line.markers) });
        }
    }
    let out = match (only, &line.deps) {
        (true, Some(driver::Deps { file: Some(f), .. })) => Some(f.as_path()),
        _ => line.out.as_deref(),
    };
    match out.filter(|o| o.as_os_str() != "-") {
        Some(path) => std::fs::write(path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))?,
        None => {
            use std::io::Write;
            std::io::stdout().write_all(text.as_bytes()).map_err(|e| format!("cannot write the output: {e}"))?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Says, once for a command and unless `-w` asks for silence, that the
/// headers of the C library read are not those of the target.
fn warn_of_foreign(pre: &ryvex_c::Preprocessed, opts: &ryvex_c::Options) {
    static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let Some(header) = &pre.foreign_header else { return };
    if opts.conversions.quiet() || SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let triple = driver::triple(opts.target());
    eprintln!(
        "warning: the headers of the C library for {triple} are not on this machine: {} is that of this machine, \
         whose types and constants may differ (RYVEX_CROSS_ROOT names the root of a system that has them, as \
         --sysroot does)",
        header.display()
    );
}

/// The files on disk a unit was made of: its rule of make.
fn unit_files(pre: &ryvex_c::Preprocessed) -> Vec<(String, PathBuf)> {
    pre.files().filter(|(name, _)| !name.starts_with('<')).map(|(n, p)| (n.to_string(), p.to_path_buf())).collect()
}

/// The model of the code of the C files of a command: that of `-fPIC` or
/// `-fPIE`, or the one a link asks (`-shared`: a shared library, `-pie`: an
/// executable of position) when it asks more. RYVEX makes
/// position-independent code for every architecture of Linux; elsewhere
/// (macOS, Windows) `-fPIC` and `-fPIE` stay without effect, and a link
/// that needs them is refused.
///
/// The code of MIPS64 is position-independent whatever the command says
/// (see [`mips_n64`]), but in the executables RYVEX links alone
/// ([`unit_model`]).
fn position_model(line: &Line, target: Target) -> Result<ryvex_codegen::pic::Model, String> {
    use ryvex_codegen::pic::Model;
    let needed = match (line.stage, line.output) {
        (Stage::Link, driver::Output::Shared) => Model::Pic,
        (Stage::Link, driver::Output::Pie) => Model::Pie,
        _ => Model::Static,
    };
    let model = match (line.model, needed) {
        (Model::Pic, _) | (_, Model::Pic) => Model::Pic,
        (Model::Pie, _) | (_, Model::Pie) => Model::Pie,
        _ => Model::Static,
    };
    // Android loads executables of position only: its code is always
    // position-independent, as clang makes it there (-fPIE by default).
    if (target.is_android() || mips_n64(target)) && model == Model::Static {
        return Ok(Model::Pie);
    }
    if target.os.elf() && target.arch != Arch::Wasm32 {
        return Ok(model);
    }
    if needed != Model::Static {
        return Err(format!(
            "{}: RYVEX makes position-independent code for Linux and FreeBSD, not for {}",
            line.output.flag(),
            target.name()
        ));
    }
    Ok(Model::Static)
}

/// Whether the target has the n64 ABI of MIPS, whose code is always
/// position-independent, as GCC and clang make it (clang says that it
/// ignores `-fno-pic`): a function finds the global offset table from its
/// own address, which its caller leaves in `$t9`, and the linkers do not
/// bind code of a fixed address to it surely. ld.lld gives a function of a
/// shared library that a `jal` and a read of the table both name (`printf`,
/// called by an object of RYVEX and one of clang) an entry of the PLT, and
/// leaves that of the table at 0 with no relocation: the other object would
/// jump to 0.
pub(crate) fn mips_n64(target: Target) -> bool {
    target.os.elf() && matches!(target.arch, Arch::Mips64 | Arch::Mips64el)
}

/// The model of the code of one C file: that of the command, but for an
/// executable of MIPS64 that RYVEX links alone, without the C library of the
/// target (`with_libc`), which has no global offset table.
fn unit_model(
    model: ryvex_codegen::pic::Model,
    target: Target,
    line: &Line,
    with_libc: bool,
) -> ryvex_codegen::pic::Model {
    use ryvex_codegen::pic::Model;
    let alone = line.stage == Stage::Link && !(with_libc && crate::crosslink::applies(target));
    if mips_n64(target) && line.model == Model::Static && line.output == driver::Output::Executable && alone {
        Model::Static
    } else {
        model
    }
}

/// The symbols that the assembly of the functions says to be hidden
/// (`asm(".hidden name")`, as configure scripts try it), on ELF: those of
/// the statements the program may reach, as with GCC, whose assembler reads
/// nothing of the others.
fn hide_by_assembly(compiled: &mut ryvex_c::Compiled, target: Target) {
    if !target.os.elf() {
        return;
    }
    let mut hidden = vec![];
    for f in &mut compiled.module.functions {
        let mut reached = None;
        for b in f.block_ids() {
            for v in f.block(b).insts.clone() {
                let ryvex_ir::Inst::Asm(asm) = f.inst_mut(v) else { continue };
                let names = ryvex_codegen::pic::hidden_names(&mut asm.template);
                if !names.is_empty() && reached.get_or_insert_with(|| reached_blocks(f)).contains(&b) {
                    hidden.extend(names);
                }
            }
        }
    }
    if !hidden.is_empty() {
        compiled.visibility.retain(|(name, _)| !hidden.contains(name));
        compiled.visibility.extend(hidden.into_iter().map(|n| (n, true)));
        compiled.visibility.sort();
        compiled.visibility.dedup();
    }
}

/// The blocks of a function its entry leads to, but through the arm of a
/// condition of constants that is never taken: `-O0` leaves the code of
/// `if (0)`.
fn reached_blocks(f: &ryvex_ir::Function) -> std::collections::HashSet<ryvex_ir::Block> {
    use ryvex_ir::{Inst, Term};
    let known = |v| match f.inst(v) {
        Inst::Iconst(k) => Some(*k != 0),
        Inst::Icmp(c, a, b) => match (f.inst(*a), f.inst(*b)) {
            (Inst::Iconst(x), Inst::Iconst(y)) => Some(c.eval(f.ty(*a)?, *x, *y)),
            _ => None,
        },
        _ => None,
    };
    let mut reached = std::collections::HashSet::new();
    let mut next: Vec<_> = f.block_ids().take(1).collect();
    while let Some(b) = next.pop() {
        if !reached.insert(b) {
            continue;
        }
        match &f.block(b).term {
            Term::Br(c, yes, no) => match known(*c) {
                Some(taken) => next.push(if taken { *yes } else { *no }),
                None => next.extend([*yes, *no]),
            },
            term => next.extend(term.successors()),
        }
    }
    reached
}

/// The position of the code with what the dynamic linker of the target
/// asks: only that of Android knows the descriptors of the thread-local
/// variables of RISC-V in every version. The code of an executable has
/// neither them nor the calls, and stays that of the workers of a
/// distributed build, which know no position.
pub(crate) fn for_the_system(position: ryvex_codegen::pic::Position, target: Target) -> ryvex_codegen::pic::Position {
    let library = position.model == ryvex_codegen::pic::Model::Pic;
    let tls_get_addr = library && matches!(target.arch, Arch::Riscv64 | Arch::Riscv32) && !target.is_android();
    ryvex_codegen::pic::Position { tls_get_addr, ..position }
}

/// Links a program with the system C compiler: the objects of the C files
/// where the files were on the command line, the other objects, archives
/// and options of the linker where they were. The output is what the
/// command asks: an executable of fixed address (`-no-pie`), an executable
/// of position (`-pie`) or a shared library (`-shared`). For the Linux of
/// another architecture, RYVEX runs the linker itself, with the C library
/// of the target ([`crate::crosslink`]).
fn link_system(line: &Line, objects: &[Vec<u8>], link: &Option<crate::linkopt::Request>) -> Result<(), String> {
    if line.mingw {
        return link_mingw(line, objects, link);
    }
    let _careful = ryvex_cache::interrupt::Careful::new();
    let dir = std::env::temp_dir().join(format!("ryvex-cc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let result = (|| {
        let mut args: Vec<std::ffi::OsString> = vec![line.output.flag().into()];
        let mut objects = objects.iter().enumerate();
        for input in &line.inputs {
            match input {
                Input::C(source) => {
                    let (i, bytes) = objects.next().ok_or("internal error: an object is missing")?;
                    let path = dir.join(format!("{i}-{}.o", source.stem()));
                    std::fs::write(&path, bytes).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
                    args.push(path.into());
                }
                Input::Link(a) => args.push(a.into()),
            }
        }
        if let Some(request) = link {
            args.extend(request.wl.iter().map(Into::into));
        }
        let out = line.out.clone().unwrap_or_else(|| PathBuf::from("a.out"));
        let target = line.opts.target();
        if crate::crosslink::applies(target) {
            return crate::crosslink::link(
                target,
                line.output,
                &args[1..],
                &out,
                line.sysroot.as_deref(),
                line.verbose,
            );
        }
        args.push("-o".into());
        args.push(out.clone().into());
        // What RYVEX's code may call of the C library's mathematics.
        if !line.link_args().any(|a| matches!(a, "-nostdlib" | "-nodefaultlibs")) {
            args.push("-lm".into());
        }
        let cc = driver::system_cc();
        if line.verbose {
            let shown: Vec<String> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
            eprintln!(" {cc} {}", shown.join(" "));
        }
        let status = std::process::Command::new(&cc)
            .args(&args)
            .env(driver::LINKING, "1")
            .stdin(std::process::Stdio::null())
            .status()
            .map_err(|e| format!("cannot run {cc}, the system C compiler that links: {e}"))?;
        if status.success() { Ok(()) } else { Err(format!("{cc} failed to link {}", out.display())) }
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

/// The cache of the front-end: the module (before the optimizer) and the
/// table of variable arguments of a unit, under the key of its preprocessed
/// tokens ([`ryvex_c::Preprocessed::key`]).
const FRONT_END: &str = "c-front-end";

/// What `--explain` compares from one build of a file to the next: the
/// options of the preprocessor, and the files it read.
const SOURCES: &str = "c-sources";

/// What the front-end gives: the unit, its key in the store, and its
/// debugging information with `-g`.
type FrontEnd = (ryvex_c::Compiled, Option<Vec<u8>>, Option<ryvex_c::debug::UnitDebug>);

/// Preprocesses a C file (always: it reads the headers, whose edits change
/// the unit). `files` gets what it read.
fn preprocessed(
    source: &Source,
    opts: &ryvex_c::Options,
    files: &mut Vec<(String, PathBuf)>,
) -> Result<ryvex_c::Preprocessed, ryvex_c::Diagnostics> {
    let pre = match source {
        Source::File(file) => ryvex_c::preprocess_unit(file, opts)?,
        Source::Stdin(text) => ryvex_c::preprocess_unit_str("<stdin>", text, opts)?,
        Source::Tests => ryvex_c::preprocess_unit_str("<tests>", ryvex_c::sanitize::RUNTIME, opts)?,
        Source::Assembly { .. } => unreachable!("assembled apart"),
    };
    *files = unit_files(&pre);
    warn_of_foreign(&pre, opts);
    Ok(pre)
}

/// The name of the object of a source, when none is given.
fn object_name(source: &Source, target: Target) -> String {
    let stem = source.stem();
    match target.os {
        Os::Windows => format!("{stem}.obj"),
        _ => format!("{stem}.o"),
    }
}

/// Parses and lowers a preprocessed unit, unless an earlier build kept the
/// module of the same preprocessed unit for the same target. With
/// `--explain`, `said` gets what changed in the sources since the last
/// build. With `debug` (`-g`), the debugging information of the unit too:
/// the places of the tokens are part of it, and the key of the unit leaves
/// them out, so nothing is kept or reused.
fn front_end(
    pre: ryvex_c::Preprocessed,
    source: &Source,
    opts: &ryvex_c::Options,
    incremental: &mut Incremental,
    said: &mut Vec<String>,
    debug: bool,
) -> Result<FrontEnd, ryvex_c::Diagnostics> {
    if debug {
        let (compiled, info) = ryvex_c::lower_debug(pre)?;
        return Ok((compiled, None, Some(info)));
    }
    if incremental.keeps() || incremental.explains() {
        let now = Sources::of(&pre, opts);
        if incremental.explains() {
            let last = incremental.record(SOURCES).and_then(|b| Sources::from_bytes(&b));
            said.extend(now.changes(last.as_ref()));
        }
        incremental.keep_record(SOURCES, &now.to_bytes());
    }
    if !incremental.keeps() {
        return Ok((ryvex_c::lower(pre)?, None, None));
    }
    // The tokens are hashed once: the keys of the unit hold their digest.
    // The processor too, beyond the baseline: with AVX, the vectors of 32
    // bytes are passed in ymm registers.
    let cpu = ryvex_codegen::cpu::current().key();
    let key = if cpu.is_empty() { reuse::key(&[&pre.key()]) } else { reuse::key(&[&pre.key(), &cpu]) }.into_bytes();
    if let Some(bytes) = incremental.kept(FRONT_END, &[&key])
        && let Some(compiled) = decode_unit(&bytes)
    {
        incremental.front_end(true);
        return Ok((compiled, Some(key), None));
    }
    let compiled = ryvex_c::lower(pre)?;
    // The errors the optimizer may leave and the warnings say lines, which
    // are not in the key, nor whether a header is one of the system.
    if compiled.refused.is_empty() && compiled.warnings.is_empty() && !compiled.unsaid {
        incremental.keep(FRONT_END, &[&key], &encode_unit(&compiled), &source.name());
    }
    incremental.front_end(false);
    Ok((compiled, Some(key), None))
}

/// The object of a unit, kept whole for the builds that find the unit as it
/// was ([`crate::unit::key_of_object`]).
const OBJECT: &str = "c-object";

/// What the optimizer made of the module of a unit: kept whole under the
/// key of the unit, the level, the stack protector, what the square
/// roots become, the rules of aliasing, whether loops are vectorized and
/// functions put together (the target is in the key), the module that the
/// optimizer gets being the module the front-end makes of that unit for that
/// target. A unit that did not change is not optimized
/// again; one that did is optimized with the work kept of each function.
const OPTIMIZED: &str = "c-optimized";

fn optimize(
    c: &mut ryvex_c::Compiled,
    key: Option<&[u8]>,
    opts: &ryvex_c::Options,
    incremental: &mut Incremental,
) -> Result<(), ryvex_c::Diagnostics> {
    let level = [
        opts.opt as u8,
        opts.stack_protector as u8,
        opts.math_errno() as u8
            | (opts.builtins as u8) << 1
            | (opts.strict_aliasing as u8) << 2
            | (opts.wrapv as u8) << 3
            | (opts.no_inline as u8) << 5
            | (opts.vectorize as u8) << 4
            | (opts.small as u8) << 6
            | (opts.no_sibling_calls as u8) << 7,
        opts.merge_functions as u8,
    ];
    let guard = format!("{:?}", opts.stack_guard);
    let level = [&level[..], guard.as_bytes()].concat();
    if let Some(key) = key
        && let Some(bytes) = incremental.kept(OPTIMIZED, &[key, &level])
        && let Some(optimized) = decode_unit(&bytes)
    {
        *c = optimized;
        incremental.optimized_whole();
        return Ok(());
    }
    incremental.run(|| ryvex_c::optimize_unit(c, opts))?;
    if let Some(key) = key {
        incremental.keep(OPTIMIZED, &[key, &level], &encode_unit(c), &format!("{:?}", opts.opt));
    }
    Ok(())
}

fn encode_unit(c: &ryvex_c::Compiled) -> Vec<u8> {
    let mut w = Writer::new();
    w.raw(&ryvex_ir::binary::module(&c.module));
    w.uint(c.variadic.len() as u64);
    for (name, named) in &c.variadic {
        w.str(name);
        w.uint(*named as u64);
    }
    w.uint(c.visibility.len() as u64);
    for (name, hidden) in &c.visibility {
        w.str(name);
        w.bool(*hidden);
    }
    w.uint(c.frames.len() as u64);
    for (name, holds) in &c.frames {
        w.str(name);
        w.bool(*holds == ryvex_c::Holds::Buffers);
    }
    w.uint(c.fast_contract.len() as u64);
    for (name, optimized) in &c.fast_contract {
        w.str(name);
        w.bool(*optimized);
    }
    w.str(&c.assembly);
    w.bytes
}

fn decode_unit(bytes: &[u8]) -> Option<ryvex_c::Compiled> {
    let r = &mut Reader::new(bytes);
    let module = ryvex_ir::binary::read_module(r.raw().ok()?).ok()?;
    let n = r.count().ok()?;
    let mut variadic = Vec::with_capacity(n);
    for _ in 0..n {
        variadic.push((r.str().ok()?, r.uint().ok()? as usize));
    }
    let n = r.count().ok()?;
    let mut visibility = Vec::with_capacity(n);
    for _ in 0..n {
        visibility.push((r.str().ok()?, r.bool().ok()?));
    }
    let n = r.count().ok()?;
    let mut frames = Vec::with_capacity(n);
    for _ in 0..n {
        let name = r.str().ok()?;
        frames.push((name, if r.bool().ok()? { ryvex_c::Holds::Buffers } else { ryvex_c::Holds::Arrays }));
    }
    let n = r.count().ok()?;
    let mut fast_contract = Vec::with_capacity(n);
    for _ in 0..n {
        fast_contract.push((r.str().ok()?, r.bool().ok()?));
    }
    let assembly = r.str().ok()?;
    r.at_end().then_some(ryvex_c::Compiled {
        module,
        variadic,
        visibility,
        frames,
        fast_contract,
        assembly,
        refused: vec![],
        warnings: vec![],
        unsaid: false,
    })
}

/// The options of the preprocessor and the files it read for a unit, by
/// the hash of their text.
struct Sources {
    options: String,
    files: Vec<(String, String)>,
}

impl Sources {
    fn of(pre: &ryvex_c::Preprocessed, opts: &ryvex_c::Options) -> Sources {
        let mut options = vec![];
        for (k, v) in &opts.defines {
            options.push(match v {
                Some(v) => format!("-D{k}={v}"),
                None => format!("-D{k}"),
            });
        }
        options.extend(opts.undefines.iter().map(|u| format!("-U{u}")));
        if let Some(v) = opts.standard.version().filter(|_| opts.standard != ryvex_c::Standard::C17) {
            options.push(format!("-std={v}"));
        }
        options.extend(opts.include_dirs.iter().map(|d| format!("-I{}", d.display())));
        for d in opts.system_include_dirs.iter().flatten() {
            options.push(format!("--sysroot {}", d.display()));
        }
        let files = pre.sources().map(|(name, text)| (name.to_string(), reuse::key(&[text.as_bytes()]))).collect();
        Sources { options: options.join(" "), files }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.str(&self.options);
        w.uint(self.files.len() as u64);
        for (name, hash) in &self.files {
            w.str(name);
            w.str(hash);
        }
        w.bytes
    }

    fn from_bytes(bytes: &[u8]) -> Option<Sources> {
        let r = &mut Reader::new(bytes);
        let options = r.str().ok()?;
        let n = r.count().ok()?;
        let mut files = Vec::with_capacity(n);
        for _ in 0..n {
            files.push((r.str().ok()?, r.str().ok()?));
        }
        r.at_end().then_some(Sources { options, files })
    }

    /// What changed since the last build, in lines for `--explain`.
    fn changes(&self, last: Option<&Sources>) -> Vec<String> {
        let Some(last) = last else { return vec![] };
        let mut out = vec![];
        if self.options != last.options {
            let show = |s: &str| if s.is_empty() { "none".to_string() } else { s.to_string() };
            out.push(format!(
                "options of the preprocessor changed: {} (were {})",
                show(&self.options),
                show(&last.options)
            ));
        }
        let before: BTreeMap<&str, &str> = last.files.iter().map(|(n, h)| (n.as_str(), h.as_str())).collect();
        let now: BTreeMap<&str, &str> = self.files.iter().map(|(n, h)| (n.as_str(), h.as_str())).collect();
        let edited: Vec<&str> =
            now.iter().filter(|(n, h)| before.get(*n).is_some_and(|b| b != *h)).map(|(n, _)| *n).collect();
        let read: Vec<&str> = now.keys().filter(|n| !before.contains_key(*n)).copied().collect();
        let unread: Vec<&str> = before.keys().filter(|n| !now.contains_key(*n)).copied().collect();
        for (what, list) in [("edited", edited), ("read now, not before", read), ("no longer read", unread)] {
            if !list.is_empty() {
                out.push(format!("sources {what} since the last build: {}", list.join(", ")));
            }
        }
        if out.is_empty() {
            out.push("the sources and the options of the preprocessor are those of the last build".into());
        }
        out
    }
}

/// What `-g` writes in an object: the debugging information of the unit,
/// and whether the optimizer changed its module.
pub(crate) type Debug<'a> = Option<(&'a ryvex_c::debug::UnitDebug, bool)>;

/// The object of a unit that is optimized, on a worker: that of `-c`, or for
/// a program of several files. The position of this thread is that of the
/// build, but for the symbols of the unit that are hidden.
pub(crate) fn object_of_unit(
    compiled: &mut ryvex_c::Compiled,
    target: Target,
    asked: &crate::unit::Asked,
    debug: Debug,
) -> Result<Vec<u8>, String> {
    hide_by_assembly(compiled, target);
    let position = (*ryvex_codegen::pic::current()).clone();
    let hidden = compiled.hidden(asked.hidden).into_iter().collect();
    let _position = Positioned::new(ryvex_codegen::pic::Position { hidden, ..position });
    if target.os.elf() || asked.linked {
        return object_of(compiled, target, None, debug);
    }
    let _protection = protected(ryvex_codegen::branch_protection::current(), &compiled.module);
    compile_for(compiled, target, true, &[]).map_err(|e| e.0)
}

/// The object of one unit of a program of several files, for the system
/// C compiler to link.
fn object_of(
    c: &ryvex_c::Compiled,
    target: Target,
    incremental: Option<&Incremental>,
    debug: Debug,
) -> Result<Vec<u8>, String> {
    let _protection = protected(ryvex_codegen::branch_protection::current(), &c.module);
    let compile = || match debug {
        Some((info, optimized)) => crate::cdebug::object(c, info, target, optimized),
        None => crate::targets::compile_for(&c.module, target, true).map_err(|e| e.0),
    };
    incremental.map_or_else(compile, |i| i.run(compile))
}

/// One C file compiled, and what to make of it.
struct Unit<'a> {
    file: &'a str,
    compiled: &'a ryvex_c::Compiled,
    target: Target,
    object: bool,
    imports: &'a [(String, Vec<String>)],
    link: &'a Option<crate::linkopt::Request>,
    debug: Debug<'a>,
    /// `--sysroot`: FreeBSD's programs are linked with its libraries.
    sysroot: Option<&'a Path>,
}

impl Unit<'_> {
    /// Writes the object or the executable.
    fn write(&self, out: &Path, incremental: &Incremental) -> Result<(), String> {
        let (compiled, target, object, link, sysroot) =
            (self.compiled, self.target, self.object, self.link, self.sysroot);
        let module = &compiled.module;
        let arch = target.arch;
        let write =
            |bytes: Vec<u8>| std::fs::write(out, bytes).map_err(|e| format!("cannot write {}: {e}", out.display()));
        let executable = || {
            use std::os::unix::fs::PermissionsExt;
            // Not the mode of a device (`-o /dev/null`, as configure scripts write).
            if std::fs::symlink_metadata(out).is_ok_and(|m| m.is_file()) {
                let _ = std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o755));
            }
        };
        let _protection = protected(ryvex_codegen::branch_protection::current(), &compiled.module);
        if !target.os.elf() {
            crate::linkopt::refuse(link, &format!("{} executables are not linked that way", target.name()))?;
            // The backends of macOS and Windows keep the code of each
            // function; the table of the functions with variable arguments
            // is in their keys, the libraries of the imports only in the
            // linking that follows.
            let bytes = incremental.run(|| compile_for(compiled, target, object, self.imports)).map_err(|e| e.0)?;
            write(bytes)?;
            if !object {
                executable();
            }
        } else if object {
            // A C compiler leaves out the options of its linker with -c;
            // those RYVEX names its own way are refused.
            if link.as_ref().is_some_and(|r| r.direct) {
                crate::linkopt::refuse(link, "-c writes an object for another linker")?;
            }
            write(object_of(compiled, target, Some(incremental), self.debug)?)?;
        } else if self.debug.is_some() {
            // The system links the object and its debugging information.
            if link.as_ref().is_some_and(|r| r.direct) {
                crate::linkopt::refuse(link, "with -g, the executable is linked by the system C compiler")?;
            }
            let object = object_of(compiled, target, Some(incremental), self.debug)?;
            let wl: Vec<&str> = link.iter().flat_map(|r| r.wl.iter().map(String::as_str)).collect();
            if crate::crosslink::applies(target) {
                let wl: Vec<String> = wl.iter().map(|s| s.to_string()).collect();
                return crate::crosslink::link_objects(
                    target,
                    driver::Output::Executable,
                    &[object],
                    &wl,
                    out,
                    sysroot,
                );
            }
            let flags: Vec<&str> = wl.into_iter().chain(["-no-pie", "-lm"]).collect();
            crate::ir::link_objects(&[object], &driver::system_cc(), &flags, out)?;
        } else if ryvex_c::is_freestanding(module) && target.abi != ryvex_codegen::Abi::Elfv1 && !target.is_freebsd() {
            // Nothing from the C library: RYVEX writes a static executable
            // alone (not of ELFv1, which GNU ld links, nor for FreeBSD, whose
            // programs reach the kernel through its C library).
            let compile = || crate::targets::compile_for(module, target, false).map_err(|e| e.0);
            let bytes = match link {
                Some(request) => {
                    // The module is optimized already: as the backend gets it.
                    let options = crate::linkopt::options_for(request, module, arch.data_layout())?;
                    let (bytes, reports) = ryvex_codegen::linkopt::with(options, || incremental.run(compile));
                    crate::linkopt::print(&reports);
                    bytes?
                }
                None => incremental.run(compile)?,
            };
            write(bytes)?;
            executable();
        } else if link.as_ref().is_some_and(|r| r.direct) {
            crate::linkopt::refuse(
                link,
                &format!("{} uses the C library: it is linked by the system C compiler", self.file),
            )?;
        } else if crate::crosslink::applies(target) && crate::crosslink::c_library(target, sysroot).is_ok() {
            // The linker of the target, with its C library.
            let object = object_of(compiled, target, Some(incremental), None)?;
            let wl: Vec<String> = link.iter().flat_map(|r| r.wl.iter().cloned()).collect();
            crate::crosslink::link_objects(target, driver::Output::Executable, &[object], &wl, out, sysroot)?;
        } else if Some(arch) != Arch::host() || target.is_freebsd() {
            // No C library of another architecture to link with.
            let needs = ryvex_c::external_symbols(module);
            let rt = ryvex_codegen::runtime::module();
            let needs: Vec<&str> =
                needs.iter().map(String::as_str).filter(|s| rt.function(s).is_none()).take(4).collect();
            let why = match crate::crosslink::c_library(target, sysroot) {
                Err(why) if crate::crosslink::applies(target) => why,
                _ => "this host links executables for its own architecture only".to_string(),
            };
            return Err(format!(
                "{} uses the C library ({}): {why}; compile with -c and link the object with the C library of {}",
                self.file,
                needs.join(", "),
                arch.name()
            ));
        } else {
            // -Wl,--gc-sections and the like go to the system linker.
            let wl: Vec<&str> = link.iter().flat_map(|r| r.wl.iter().map(String::as_str)).collect();
            incremental.run(|| crate::ir::link_with_cc_flags(module, target, out, "-c", &wl))?;
        }
        Ok(())
    }
}
