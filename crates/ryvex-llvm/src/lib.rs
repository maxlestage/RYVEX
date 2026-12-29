//! LLVM IR for RYVEX: reads textual LLVM IR (`.ll`) and translates it into a
//! module of the RYVEX IR, so that every language with an LLVM front-end (C
//! and C++ through clang, Rust, Swift, Zig, Fortran...) is compiled by RYVEX's
//! own optimizer and backends. LLVM's code generator is not used.
//!
//! The front-ends that write LLVM IR have already lowered their calling
//! conventions for one target (`byval`, `sret`, `{ i64, i64 }` results, the
//! layout of `va_list`): the IR is imported for that target only, the one its
//! `target triple` names ([`triple_target`]).
//!
//! The targets are those RYVEX has a backend for: Linux on x86-64, AArch64,
//! RISC-V, LoongArch64, PowerPC64 (ELFv2, both byte orders), MIPS64 (n64,
//! both byte orders), s390x and SPARC64 (V9), and the three of 32-bit
//! pointers: i686 (System V i386), RISC-V 32 (ILP32D) and ARMv7 (the
//! hard-float EABI, AAPCS-VFP); Windows on x86-64 and on ARM64 (the triples
//! of MSVC and of MinGW); macOS on Apple Silicon and on x86-64; and
//! WebAssembly (`wasm32`), alone or for a WASI system.
//!
//! On WebAssembly (see the module `wasm`), pointers have 4 bytes in memory,
//! the convention is that of the C ABI of the tools of WebAssembly (a
//! structure of several values goes through memory, the variable arguments
//! are in a buffer of the caller), and [`Imported::wasm`] tells the backend
//! the names the module has for its host. Atomic operations and thread-local
//! variables are plain ones, as the module has one thread; an `invoke` is a
//! call, as nothing unwinds. Modules made for threads, for the exceptions of
//! WebAssembly or with references to objects of the host are refused.
//!
//! On the targets of 32 bits a `ptr` of the RYVEX IR keeps its 8 bytes and
//! the backend takes its low half: a `ptrtoint` to `i64` has nothing in its
//! high half, an `inttoptr` drops it. The layout of memory is that of the
//! `datalayout` of the module (pointers of 4 bytes, an `i64` and a `double`
//! aligned on 4 on i686); a size given to the C library (`memcpy`, `malloc`)
//! is an `i32`. The functions of 64-bit integers the backends call there
//! (`__divdi3`, the `__aeabi_*` of ARMv7) are not written by the import: the
//! program is linked with them. clang puts structures in the IR already
//! split for these conventions (`byval`, `[2 x i32]`, a `{ float, float }`
//! result as an `i64` on i686, the floats of a variadic call of ARMv7 in
//! core registers): the import places each value where LLVM's code
//! generator does, the pads in between included.
//! Big-endian PowerPC64 is taken to follow ELFv2, as clang does for musl
//! (`-mabi=elfv2`). The IR of ELFv1, the convention of its triple with
//! glibc (whose data layout says `Fi64`), imports the same way, the two
//! lowering the arguments of C alike but for the structures of floats, which
//! only ELFv2 passes in float registers: the backend
//! `ryvex_ppc64::Ppc64Elfv1` compiles it, with function descriptors, for
//! the linker of the system. [`import_for`] takes either for the triple
//! (`ryvex ir build` chooses ELFv1 by the data layout). [`import`] imports for
//! Linux; [`import_for`] for a system too, and tells what the code
//! generation for Apple Silicon must know about the calls of the module
//! ([`Imported::variadic`]). What a target cannot have is refused, and
//! says so: a `long double` of 80 bits (`x86_fp80`) elsewhere than on Linux
//! for x86-64 and i686, where it is computed by x87 as ryvex-c computes it,
//! one of 128 bits (`fp128`), and unwinding on the targets whose backend
//! writes no tables for it.
//!
//! ```text
//! clang -O2 -S -emit-llvm prog.c -o prog.ll
//! swiftc -O -emit-ir prog.swift -o prog.ll
//! ```
//!
//! Swift (x86-64 only): functions and calls `swiftcc` become those of the
//! Swift convention of the IR ([`ryvex_ir::Conv::Swift`]), where the context
//! (`swiftself`) and the error (`swifterror`) have registers of their own.
//! The tables of the Swift runtime keep their sections and their relative
//! pointers (32-bit distances, [`ryvex_ir::RelocForm::Rel32`]); the address of
//! a symbol of the Swift libraries is read from an object of the module. The
//! object links with `swiftc prog.o -Xclang-linker -no-pie`. Asynchronous
//! functions (`swifttailcc`, `swiftasync`) are refused.
//!
//! On x86-64, functions and calls `win64cc` and `x86_64_sysvcc` (`ms_abi` and
//! `sysv_abi` of clang) become those of these conventions in the IR, where
//! they pass integers of 64 bits at most, pointers, `float` and `double`
//! only (what clang writes of most C signatures in the convention of
//! Windows); others, and the definitions with variable arguments, are
//! refused.
//!
//! Exceptions (C++, Rust with `panic=unwind`): `invoke`, `landingpad`,
//! `resume`, the `personality` of a function and `llvm.eh.typeid.for` become
//! the calls that may unwind of the IR ([`ryvex_ir::Term::Invoke`],
//! [`ryvex_ir::Inst::LandingPad`]). A phi of a landing block becomes a slot
//! of the frame, written before each call that unwinds to the block. The
//! backends for Linux on x86-64, AArch64, RISC-V 64, LoongArch64,
//! PowerPC64, MIPS64, s390x, SPARC64, i686 and ARMv7 write the tables the
//! unwinder of the system reads (on ARMv7, those of the exception handling
//! ABI of ARM); those for macOS on x86-64 and arm64, the tables of Mach-O
//! (`__compact_unwind`, `__gcc_except_tab`, the personality through the
//! global offset table). On Windows x86-64 and ARM64, the exceptions are
//! those of MinGW (`x86_64-w64-mingw32` and `aarch64-w64-mingw32`,
//! personality `__gxx_personality_seh0`; `rust_eh_personality` for rustc's
//! `*-windows-gnu*` targets): the unwinding information of a function names
//! that handler, which reads the tables of the Itanium ABI that follow it.
//!
//! The funclets of the Microsoft convention (`catchswitch`, `catchpad`,
//! `catchret`, `cleanuppad`, `cleanupret`, which clang writes for
//! `x86_64-pc-windows-msvc`, and rustc for its panics) become functions of
//! the module that share one object of the frame of their parent
//! ([`ryvex_ir::funclets`]), on x86-64: the C++ exceptions and the panics
//! (`__CxxFrameHandler3`), and `__try`, `__except` and `__finally`
//! (`__C_specific_handler`). `llvm.localescape`, `llvm.localrecover` and
//! `llvm.eh.recoverfp` go through that object. As with LLVM, a cleanup in a
//! cleanup is left out. Refused: a `catchswitch` in a cleanup, an object
//! caught that is aligned beyond 16 bytes, what reads the frame of the
//! function from a funclet, the other personalities, and all of them on
//! ARM64 (`aarch64-pc-windows-msvc`), whose backend does not write their
//! tables.
//!
//! Thread-local variables, defined or declared, are those of the system
//! ([`ryvex_codegen::tls`]): of ELF for Linux and FreeBSD on every
//! architecture, and for Android from API level 29 on, in the
//! models clang chooses; of Windows (`_tls_index` and the section `.tls`) and
//! of macOS (the descriptors of `__DATA,__thread_vars`) on x86-64 and ARM64.
//! Android emulates them below, where another name of one (an alias) is
//! refused. They are refused elsewhere, as are one that may be absent
//! (`extern_weak`) and one whose address is in the value of another variable.
//!
//! Labels as values (`&&label`, `goto *p`): a `blockaddress` is a number that
//! no other label has, and an `indirectbr` a `switch` on these numbers. It is
//! accepted in a module that only keeps the labels, compares them for
//! equality, takes their differences and goes to them; one that reads the
//! memory at a label, or gives it to a function or another module, is refused
//! (see the module `labels`).
//!
//! `llvm.returnaddress` and `llvm.frameaddress` are read for the function
//! itself (level 0), from the place where its backend keeps the address it
//! returns to, and on x86 and AArch64 for its callers, through the chain of
//! the frames; any is refused on SPARC64 and on Windows ARM64, where that
//! place is not fixed.
//!
//! An `alloca` of a size known only when the program runs takes its memory
//! from `malloc`, and gives it back at `llvm.stackrestore` and when its
//! function returns or resumes an exception; a function an exception leaves
//! without a landing pad does not give it back. On Windows and on
//! WebAssembly it takes it from the stack: whatever leaves the function gives
//! it back.
//!
//! ```no_run
//! let text = std::fs::read_to_string("prog.ll").unwrap();
//! let module = ryvex_llvm::import(&text, ryvex_llvm::Arch::X86_64).unwrap();
//! ```
//!
//! Symbols: `linkonce_odr` (the inline functions, the templates and the
//! vtables of C++) is [`ryvex_ir::Linkage::Once`]; `linkonce`, `weak`,
//! `weak_odr` and `common` are [`ryvex_ir::Linkage::Weak`]: nothing is
//! concluded from a definition another module may replace, or, for an
//! explicit instantiation (`weak_odr`), from one that must be kept. A
//! definition `available_externally` is a copy of the module's own for a
//! function that is only called, and a declaration otherwise (but in a program
//! of Swift): its address is that of the definition of another module.
//! `extern_weak` declarations are the [`ryvex_ir::Module::weak_refs`] of the
//! module, aliases its [`ryvex_ir::Module::aliases`]. The groups of
//! `comdat` are not those of the object, which has one for each symbol that
//! is `linkonce_odr`, and on Windows `weak_odr`. They are read for Windows
//! where another name than that of the data leads one, as the table of the
//! virtual functions of a class with RTTI in the ABI of Microsoft (`largest`);
//! the other choices than `any` are refused there. The section a definition names is kept, and what is
//! `hidden` or `protected` is told apart ([`Imported::hidden`],
//! [`Imported::protected`]). The code of the backends reaches the symbols as
//! its position asks ([`ryvex_codegen::pic`]), which the flags `PIC Level`
//! and `PIE Level` of the module give ([`Imported::model`]): `dso_local` says
//! no more, but in a module of `-fsemantic-interposition`, where a
//! definition without it may be replaced by that of another module of the
//! running program, and is read as a weak one. An `ifunc` is refused. The symbols of
//! `llvm.used` and `llvm.compiler.used` are the [`ryvex_ir::Module::used`] of
//! the module, kept when nothing names them, those of the first by the
//! linker too. Module-level inline assembly is read when it only says
//! something of symbols (`.globl`, `.weak`, `.hidden`, `.protected`:
//! `<iostream>` of libstdc++ asks for its initialization so); any other is
//! given apart ([`Imported::assembly`]) where RYVEX has an assembler and the
//! objects are of ELF, and refused elsewhere. The inline assembly of a function, `asm!` of Rust too, is
//! encoded by the assembler of RYVEX on x86-64, i686, AArch64 and RISC-V;
//! the other targets take an empty statement only (see the module `asm`).
//!
//! Volatile and atomic accesses are calls the optimizer leaves alone, the
//! atomic ones sequentially consistent (see the module `memory`). Those of
//! 16 bytes are instructions on AArch64, and on x86-64 when the module may
//! use `cmpxchg16b` (`-mcx16`); there without it, on the other targets, and
//! at an address that is not aligned, they are calls of libatomic, as
//! clang's are: the program is linked with `-latomic`, which `ryvex ir build`
//! does by itself.
//!
//! Values: `i1` is an `i8` holding 0 or 1; integers of other widths up to 64
//! bits live in the next RYVEX integer, their upper bits cleared; `i128` is a
//! pair of `i64`. Aggregates and vectors are taken apart into their scalar
//! elements (leaves), which `extractvalue`, `insertvalue`, `extractelement`...
//! pick and replace; in memory they have the layout of the target.

pub mod debug;
pub mod layout;
pub mod llvm;
pub mod metadata;
pub mod translate;

mod abi;
mod abi32;
mod arm;
mod asm;
mod consts;
mod contract;
mod freeze;
mod funclets;
mod half;
mod intrinsics;
mod keep;
mod labels;
mod lanes;
mod lexer;
mod mask;
mod masked;
mod memory;
mod module_asm;
mod parser;
mod pieces;
mod places;
mod processor;
mod shuffles;
mod ssp;
mod vectors;
mod wasm;
mod wide;
mod x87;

pub use ryvex_codegen::{Arch, Os, Target};

use std::fmt;

/// An error, with the line of the text it is about (0 when it is about the
/// module as a whole).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub line: u32,
    pub message: String,
}

impl Error {
    pub fn new(line: u32, message: impl Into<String>) -> Error {
        Error { line, message: message.into() }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.line > 0 { write!(f, "line {}: {}", self.line, self.message) } else { f.write_str(&self.message) }
    }
}

impl std::error::Error for Error {}

/// Parses the text of a module of LLVM IR.
pub fn parse(text: &str) -> Result<llvm::Module, Error> {
    let mut m = parser::parse(text)?;
    module_asm::apply(&mut m);
    Ok(m)
}

/// Parses the text of a module of LLVM IR with its debugging information,
/// for the marks of [`debug`]. `exact`: the optimizer of RYVEX does not
/// change the module after, and every instruction has a mark of its place.
pub fn parse_debug(text: &str, exact: bool) -> Result<llvm::Module, Error> {
    let mut m = parser::parse_debug(text, exact)?;
    module_asm::apply(&mut m);
    Ok(m)
}

/// A module imported for a target, and what its code generation must be
/// told that the IR does not say.
#[derive(Clone, Debug, PartialEq)]
pub struct Imported {
    pub module: ryvex_ir::Module,
    /// For macOS on Apple Silicon: the functions with variable arguments of
    /// other modules that the module calls by name, with the number of
    /// values of their named parameters, for `ryvex_a64::darwin::Variadic`
    /// (the convention puts the variable ones on the stack). Empty for the
    /// other targets. Sorted by name.
    pub variadic: Vec<(String, usize)>,
    /// For x86-64 and i686: the extensions of the processor every function
    /// the module defines may use ([`cpu_features`]); the baseline for the
    /// other targets.
    pub cpu: ryvex_codegen::cpu::Features,
    /// Whether a function the module defines asks for the stack to be
    /// realigned ([`stack_realign`]).
    pub stack_realign: bool,
    /// For ARMv7: whether the module is Thumb-2 code ([`thumb_mode`]).
    pub thumb: bool,
    /// The symbols of the module that are `hidden` (those of inline
    /// functions with `-fvisibility-inlines-hidden`, of a unit compiled with
    /// `-fvisibility=hidden`), for [`ryvex_codegen::pic::Position::hidden`].
    pub hidden: Vec<String>,
    /// The symbols the module defines that are `protected`, for
    /// [`ryvex_codegen::pic::Position::protected`].
    pub protected: Vec<String>,
    /// What the code of the module is for, as its flags say ([`model`]).
    pub model: ryvex_codegen::pic::Model,
    /// Whether a function the module defines asks for a frame pointer
    /// ([`frame_pointer`]).
    pub frame_pointer: bool,
    /// Whether the code may use the bytes below rsp ([`red_zone`]).
    pub red_zone: bool,
    /// The alignment of the stack of x86-64 ([`stack_align`]).
    pub stack_align: u32,
    /// Whether each page of a large frame is touched ([`stack_probes`]).
    pub stack_probes: bool,
    /// The registers made 0 before a function returns ([`zero_regs`]).
    pub zero_regs: Option<ryvex_codegen::zero_regs::Which>,
    /// What the processor checks of the jumps and the returns
    /// ([`branch_protection`]).
    pub protection: ryvex_codegen::branch_protection::Protection,
    /// Whether the code may have tables of jumps ([`jump_tables`]).
    pub jump_tables: bool,
    /// The assembly of the module (`module asm`: `global_asm!` and the naked
    /// functions of Rust, the `asm("...")` that C has out of its functions)
    /// and the functions `naked`, whose body is assembly alone,
    /// for `ryvex_asm::file::assemble` with its `part`: its object is to be
    /// joined to that of [`Imported::module`], which does not hold it. Empty
    /// when there is none, or when it only says something of symbols, which
    /// `module` then says.
    pub assembly: String,
    /// What the marks for a debugger in the functions of the module mean,
    /// for a module read with its debugging information ([`parse_debug`]).
    pub debug: Option<debug::DebugInfo>,
    /// For WebAssembly: the names of the module for its host and the types
    /// of the functions of others, for [`ryvex_codegen::wasm::scoped`].
    pub wasm: ryvex_codegen::wasm::Interface,
}

impl Imported {
    /// The module alone, for what has no place for its assembly: an error
    /// when it has some.
    pub fn without_assembly(self) -> Result<ryvex_ir::Module, Error> {
        match self.assembly.lines().next() {
            Some(line) => Err(in_assembly(line)),
            None => Ok(self.module),
        }
    }
}

fn in_assembly(line: &str) -> Error {
    Error::new(0, format!("module-level inline assembly, which only an object or an executable can hold: {line:?}"))
}

/// Translates a module of LLVM IR into the RYVEX IR, for `target` on Linux.
pub fn translate(module: &llvm::Module, target: Arch) -> Result<ryvex_ir::Module, Error> {
    let target = Target::new(target, Os::Linux);
    let t = translate::module(module, target)?;
    match module.module_asm.iter().map(|a| &**a).chain(t.naked.lines()).next() {
        Some(a) => Err(in_assembly(a)),
        None => Ok(t.module),
    }
}

/// Parses and translates: [`parse`], then [`translate`].
pub fn import(text: &str, target: Arch) -> Result<ryvex_ir::Module, Error> {
    translate(&parse(text)?, target)
}

/// Translates a module of LLVM IR into the RYVEX IR, for an architecture on
/// an operating system.
///
/// The extensions of the module ([`cpu_features`]) tell how its vectors of
/// 32 bytes cross calls: in ymm registers with AVX.
pub fn translate_for(module: &llvm::Module, target: Target) -> Result<Imported, Error> {
    let cpu = match target.arch {
        Arch::X86_64 | Arch::I686 => cpu_features(module),
        Arch::Riscv64 | Arch::Riscv32 => riscv_features(module),
        _ => ryvex_codegen::cpu::Features::BASELINE,
    };
    let mut t = ryvex_codegen::cpu::with(cpu, || translate::module(module, target))?;
    if t.module.functions.iter().any(|f| f.cpu.is_some()) {
        // Those of every function said, so that the optimizer can compare
        // them where it inlines one in another.
        for f in t.module.functions.iter_mut().filter(|f| f.cpu.is_none()) {
            f.cpu = Some(cpu.names());
        }
    }
    let thumb = target.arch == Arch::Armv7 && thumb_mode(module);
    Ok(Imported {
        module: t.module,
        variadic: t.variadic,
        cpu,
        stack_realign: stack_realign(module),
        thumb,
        hidden: hidden(module),
        protected: protected(module),
        model: model(module),
        frame_pointer: frame_pointer(module),
        red_zone: red_zone(module),
        stack_align: stack_align(module, target)?,
        stack_probes: stack_probes(module),
        zero_regs: zero_regs(module)?,
        protection: branch_protection(module, target)?,
        jump_tables: jump_tables(module),
        assembly: module.module_asm.iter().map(|line| format!("{line}\n")).chain([t.naked]).collect(),
        debug: t.debug,
        wasm: t.wasm,
    })
}

/// The symbols of a module that are `hidden`, those it defines and those it
/// declares, sorted.
pub fn hidden(module: &llvm::Module) -> Vec<String> {
    let functions = module.functions.iter().filter(|f| f.hidden && !f.name.starts_with("llvm.")).map(|f| &f.name);
    let globals = module.globals.iter().filter(|g| g.hidden).map(|g| &g.name);
    let aliases = module.aliases.iter().filter(|a| a.hidden).map(|a| &a.name);
    let mut out: Vec<String> = functions.chain(globals).chain(aliases).map(|n| consts::symbol(n)).collect();
    out.sort();
    out
}

/// The symbols a module defines that are `protected`, sorted.
pub fn protected(module: &llvm::Module) -> Vec<String> {
    let functions = module.functions.iter().filter(|f| f.protected && !f.is_declaration()).map(|f| &f.name);
    let globals = module.globals.iter().filter(|g| g.protected && g.init.is_some()).map(|g| &g.name);
    let aliases = module.aliases.iter().filter(|a| a.protected).map(|a| &a.name);
    let mut out: Vec<String> = functions.chain(globals).chain(aliases).map(|n| consts::symbol(n)).collect();
    out.sort();
    out
}

/// What the code of a module is for, as its flags say: a shared library
/// with a `PIC Level` (`-fPIC`), an executable of position with a `PIE
/// Level` too (`-fPIE`, the default of clang on most systems), an
/// executable of fixed address without them.
pub fn model(module: &llvm::Module) -> ryvex_codegen::pic::Model {
    use ryvex_codegen::pic::Model;
    let set = |flag: &str| module.flag(flag).is_some_and(|level| level != "0");
    match (set("PIC Level"), set("PIE Level")) {
        (_, true) => Model::Pie,
        (true, false) => Model::Pic,
        (false, false) => Model::Static,
    }
}

/// Whether the module of ARMv7 is Thumb-2 code, as clang `-mthumb` writes
/// it: the `"target-features"` of the functions it defines with
/// `+thumb-mode` (`-thumb-mode` for A32), or, where none of them says, a
/// triple `thumbv7...`. The functions of one module are made in one set:
/// those that disagree with the others (`__attribute__((target("arm")))`)
/// are made in the set of the triple.
pub fn thumb_mode(module: &llvm::Module) -> bool {
    let triple = module.triple.as_deref().is_some_and(|t| t.starts_with("thumb"));
    let said: Vec<bool> = module
        .functions
        .iter()
        .filter(|f| !f.is_declaration())
        .filter_map(|f| {
            let features = f.string_attr(module, "target-features")?;
            features.split(',').rev().find_map(|feature| match feature {
                "+thumb-mode" => Some(true),
                "-thumb-mode" => Some(false),
                _ => None,
            })
        })
        .collect();
    match said.first() {
        Some(&first) if said.iter().all(|&s| s == first) => first,
        _ => triple,
    }
}

/// Whether a function the module defines has the attribute
/// `"stackrealign"`, which clang `-mstackrealign` writes on every function:
/// the code of the module is then made with the stack realigned
/// ([`ryvex_codegen::realign`], which the backend of i686 reads). Every
/// function of the module is then realigned, which is safe for those that
/// did not ask.
pub fn stack_realign(module: &llvm::Module) -> bool {
    module.functions.iter().any(|f| !f.is_declaration() && f.string_attr(module, "stackrealign").is_some())
}

/// Whether a function the module defines has the attribute
/// `"frame-pointer"="all"` (or `"non-leaf"`), which clang writes at `-O0` on
/// Linux and with `-fno-omit-frame-pointer`: the code of the module is then
/// made with a frame pointer in every function
/// ([`ryvex_codegen::frame_pointer`], which those of x86-64, AArch64 and
/// RISC-V read). On AArch64, `"non-leaf"`, which clang writes at every
/// level, is what the backend does without being asked.
pub fn frame_pointer(module: &llvm::Module) -> bool {
    let aarch64 = module.triple.as_deref().and_then(triple_arch) == Some(Arch::Aarch64);
    module.functions.iter().any(|f| {
        !f.is_declaration()
            && match f.string_attr(module, "frame-pointer") {
                Some("all") => true,
                Some("non-leaf") => !aarch64,
                _ => false,
            }
    })
}

/// Whether the functions the module defines may use the red zone of x86-64:
/// one with the attribute `noredzone` (`-mno-red-zone`, the kernels in Rust)
/// takes it from all ([`ryvex_codegen::red_zone`]).
pub fn red_zone(module: &llvm::Module) -> bool {
    !module.functions.iter().any(|f| !f.is_declaration() && f.has_attr(module, "noredzone"))
}

/// The alignment of the stack of the module on x86-64: 16, or the 8 of the
/// flag `override-stack-alignment`, that clang writes with
/// `-mstack-alignment=8` and rustc for the kernels
/// ([`ryvex_codegen::overalign::stack`]).
pub fn stack_align(module: &llvm::Module, target: Target) -> Result<u32, Error> {
    match module.flag("override-stack-alignment") {
        Some("8") if target.arch == Arch::X86_64 => {
            if cpu_features(module).has(ryvex_codegen::cpu::Features::NO_SSE) {
                return Ok(8);
            }
            Err(Error::new(0, "a stack aligned to 8 bytes is for code without the registers of SSE (-mno-sse)"))
        }
        Some(n) if n != "16" && matches!(target.arch, Arch::X86_64 | Arch::I686) => {
            Err(Error::new(0, format!("a stack aligned to {n} bytes (override-stack-alignment) is not supported")))
        }
        _ => Ok(16),
    }
}

/// The registers that the functions of the module make 0 before they
/// return, by the attribute `"zero-call-used-regs"` that clang gives them
/// with `-fzero-call-used-regs=` ([`ryvex_codegen::zero_regs`]). Where they
/// differ, all those that one asks for: a register made 0 that a function
/// does not ask for changes nothing of what it does.
pub fn zero_regs(module: &llvm::Module) -> Result<Option<ryvex_codegen::zero_regs::Which>, Error> {
    use ryvex_codegen::zero_regs::Which;
    let mut all: Option<Which> = None;
    for f in module.functions.iter().filter(|f| !f.is_declaration()) {
        let Some(name) = f.string_attr(module, "zero-call-used-regs") else { continue };
        let which =
            Which::named(name).map_err(|e| Error::new(0, format!("\"zero-call-used-regs\"=\"{name}\": {e}")))?;
        all = match (all, which) {
            (Some(a), Some(b)) => Some(Which { used: a.used && b.used, args: a.args && b.args }),
            (a, b) => a.or(b),
        };
    }
    Ok(all)
}

/// What the processor is to check of the jumps by a register and of the
/// returns of the module, by its flags ([`ryvex_codegen::branch_protection`]):
/// `cf-protection-branch` and `cf-protection-return`, that clang writes with
/// `-fcf-protection`, and `branch-target-enforcement`, `sign-return-address`,
/// `sign-return-address-all` and `guarded-control-stack`, with
/// `-mbranch-protection=`. Only the objects of ELF have it.
pub fn branch_protection(
    module: &llvm::Module,
    target: Target,
) -> Result<ryvex_codegen::branch_protection::Protection, Error> {
    use ryvex_codegen::branch_protection::{Protection, Returns};
    let set = |flag: &str| module.flag(flag).is_some_and(|v| v != "0");
    Ok(match target.arch {
        _ if !target.os.elf() => Protection::default(),
        Arch::X86_64 | Arch::I686 => Protection {
            branch: set("cf-protection-branch"),
            stack: set("cf-protection-return"),
            returns: Returns::Plain,
        },
        Arch::Aarch64 => {
            if set("sign-return-address") && set("sign-return-address-with-bkey") {
                return Err(Error::new(0, "return addresses signed with the key B: RYVEX signs with the key A only"));
            }
            let returns = match (set("sign-return-address"), set("sign-return-address-all")) {
                (false, _) => Returns::Plain,
                (true, false) => Returns::Signed,
                (true, true) => Returns::SignedInLeaves,
            };
            Protection { branch: set("branch-target-enforcement"), stack: set("guarded-control-stack"), returns }
        }
        _ => Protection::default(),
    })
}

/// Whether the code of the module may have tables of jumps: not where a
/// function it defines has `"no-jump-tables"="true"` (`-fno-jump-tables`).
pub fn jump_tables(module: &llvm::Module) -> bool {
    !module.functions.iter().any(|f| !f.is_declaration() && f.string_attr(module, "no-jump-tables") == Some("true"))
}

/// Whether a function the module defines has the attribute `"probe-stack"`,
/// which rustc writes on all and clang with `-fstack-clash-protection`: each
/// page of the large frames is touched ([`ryvex_codegen::stack_probes`]).
pub fn stack_probes(module: &llvm::Module) -> bool {
    module.functions.iter().any(|f| !f.is_declaration() && f.string_attr(module, "probe-stack").is_some())
}

/// The extensions of x86-64 that the code of every function the module
/// defines may use: for each, those of its `"target-cpu"` (that RYVEX
/// knows: `x86-64-v3`, `haswell`...) with its `"target-features"`
/// (`+sse4.1,+avx...`), as clang and rustc write them; then those all have
/// in common. A function made for a better processor than the others
/// (`__attribute__((target("avx2")))`) does not give the others what it
/// has: it says itself what it may use ([`ryvex_ir::Function::cpu`]), and
/// only its vectors of 32 bytes cross calls as theirs. A module without
/// those attributes is for the baseline.
pub fn cpu_features(module: &llvm::Module) -> ryvex_codegen::cpu::Features {
    use ryvex_codegen::cpu::Features;
    let defined = module.functions.iter().filter(|f| !f.is_declaration());
    defined.map(|f| features_of(module, f)).reduce(Features::common).unwrap_or(Features::BASELINE)
}

/// What the code of RISC-V may use: the instructions of 16 bits, unless a
/// function the module defines is for a processor without them.
fn riscv_features(module: &llvm::Module) -> ryvex_codegen::cpu::Features {
    use ryvex_codegen::cpu::Features;
    let defined = module.functions.iter().filter(|f| !f.is_declaration());
    let mut all = defined.map(|f| Features::of_llvm_riscv(f.string_attr(module, "target-features").unwrap_or("")));
    all.find(|f| *f == Features::NO_C).unwrap_or(Features::BASELINE)
}

/// The extensions of x86-64 a function says it is made for.
pub(crate) fn features_of(module: &llvm::Module, f: &llvm::Function) -> ryvex_codegen::cpu::Features {
    use ryvex_codegen::cpu::Features;
    let cpu = f.string_attr(module, "target-cpu").and_then(Features::of_cpu).unwrap_or(Features::BASELINE);
    cpu.apply_llvm(f.string_attr(module, "target-features").unwrap_or(""))
}

/// Whether a function is for processors of x86-64 with `cmpxchg16b`.
pub(crate) fn has_cx16(module: &llvm::Module, f: &llvm::Function) -> bool {
    let features = f.string_attr(module, "target-features").unwrap_or("");
    features.split(',').rfind(|x| x.ends_with("cx16")) == Some("+cx16")
}

/// Parses and translates: [`parse`], then [`translate_for`].
pub fn import_for(text: &str, target: Target) -> Result<Imported, Error> {
    translate_for(&parse(text)?, target)
}

/// The architecture a target triple names (`x86_64-unknown-linux-gnu`...).
pub fn triple_arch(triple: &str) -> Option<Arch> {
    let arch = triple.split('-').next()?;
    match arch {
        "x86_64" | "amd64" => Some(Arch::X86_64),
        "aarch64" | "arm64" => Some(Arch::Aarch64),
        "riscv64" => Some(Arch::Riscv64),
        "riscv32" => Some(Arch::Riscv32),
        "armv7" | "armv7a" | "armv7l" | "thumbv7" | "thumbv7a" | "thumbv7l" => Some(Arch::Armv7),
        "loongarch64" => Some(Arch::Loongarch64),
        "powerpc64le" | "ppc64le" => Some(Arch::Ppc64le),
        "mips64el" => Some(Arch::Mips64el),
        "mips64" => Some(Arch::Mips64),
        "s390x" => Some(Arch::S390x),
        "powerpc64" | "ppc64" => Some(Arch::Ppc64),
        "sparc64" | "sparcv9" => Some(Arch::Sparc64),
        "i386" | "i486" | "i586" | "i686" => Some(Arch::I686),
        "wasm32" => Some(Arch::Wasm32),
        _ => None,
    }
}

/// Why the LLVM IR of a triple of 32-bit ARM is not imported: a version before ARMv7-A
/// (`arm-linux-gnueabi` is ARMv4T for clang, see
/// [`ryvex_codegen::arm`]), or the soft-float convention of Linux
/// (`armv7a-linux-gnueabi`), whose floats cross calls in the core
/// registers; `None` for the others (ARMv7-A with `gnueabihf` or
/// `musleabihf`, Android).
pub fn refused_arm(triple: &str) -> Option<String> {
    let arch = triple.split('-').next()?;
    let words: Vec<&str> = system_words(triple).collect();
    let hard = words.iter().any(|w| matches!(*w, "gnueabihf" | "musleabihf"));
    let android = words.iter().any(|w| matches!(*w, "android" | "androideabi"));
    let level = match ryvex_codegen::arm::Level::of_triple(arch, hard)? {
        Ok(level) => level,
        Err(e) => return Some(e),
    };
    if level != ryvex_codegen::arm::Level::V7 {
        return Some(format!(
            "clang reads it as {}: RYVEX imports the LLVM IR of 32-bit ARM for ARMv7-A, and ryvex cc compiles C \
             for the older versions",
            level.name()
        ));
    }
    (!hard && !android).then(|| {
        "floats cross calls in the core registers there: RYVEX imports the LLVM IR of 32-bit ARM Linux with the \
         hard-float convention (gnueabihf), and ryvex cc compiles C with the other"
            .to_string()
    })
}

/// Whether a module whose triple names no version of ARM
/// (`arm-unknown-linux-gnueabihf`) is ARMv7-A by the `"target-features"` of
/// its functions, `+v7` and `+aclass`: so rustc writes its targets
/// `armv7-unknown-linux-gnueabihf`, `-musleabihf` and
/// `armv7-linux-androideabi`. One that says no features (`__rust_try` of
/// rustc) is of the version of the others. The convention is still that of
/// the triple ([`refused_arm`]).
pub(crate) fn says_armv7(module: &llvm::Module, triple: &str) -> bool {
    let is_v7 = |features: &str| {
        let has =
            |name| features.split(',').rev().find(|x| x.get(1..) == Some(name)).is_some_and(|x| x.starts_with('+'));
        has("v7") && has("aclass")
    };
    let mut defined = module.functions.iter().filter(|f| !f.is_declaration()).peekable();
    let none = defined.peek().is_none();
    let said: Vec<bool> = defined.filter_map(|f| f.string_attr(module, "target-features")).map(is_v7).collect();
    armv7_named(triple).is_some_and(|t| refused_arm(&t).is_none())
        && (none || !said.is_empty() && !said.contains(&false))
}

/// A triple `arm-...` with the name of ARMv7 for that of its architecture.
fn armv7_named(triple: &str) -> Option<String> {
    Some(format!("armv7-{}", triple.strip_prefix("arm-")?))
}

/// The target of a module from its triple alone, before it is read: that of
/// [`triple_target`], and ARMv7-A for a triple `arm-...`, whose functions
/// say the version. The translation refuses a module where they do not.
pub fn module_target(triple: &str) -> Option<Target> {
    triple_target(triple).or_else(|| triple_target(&armv7_named(triple)?))
}

/// The words of the system of a triple, without their versions.
fn system_words(triple: &str) -> impl Iterator<Item = &str> {
    triple.split('-').skip(1).map(|part| part.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.'))
}

/// The system a triple names when its conventions are none of those the
/// importer knows: Cygwin (Windows with a `long` of 64 bits), the systems
/// of Apple other than macOS, Android on the architectures RYVEX does not
/// compile for there (32-bit ARM, whose floats are passed in the integer
/// registers, and x86), and FreeBSD on those it does not compile for there
/// (PowerPC64, with its `long double` of 64 bits).
pub fn foreign_system(triple: &str) -> Option<&str> {
    let android = triple_arch(triple).is_some_and(|arch| !ryvex_codegen::android::supported(arch));
    let freebsd = triple_arch(triple).is_some_and(|arch| !ryvex_codegen::freebsd::supported(arch));
    system_words(triple).find(|w| {
        matches!(*w, "cygwin" | "ios" | "tvos" | "watchos" | "xros" | "driverkit")
            || android && matches!(*w, "android" | "androideabi")
            || freebsd && *w == "freebsd"
    })
}

/// The major version of FreeBSD a triple names (`x86_64-unknown-freebsd15.1`:
/// 15, 0 when it says none), `None` when the triple is not for FreeBSD.
fn freebsd_version(triple: &str) -> Option<u16> {
    triple.split('-').skip(1).find_map(|part| {
        let release = part.strip_prefix("freebsd")?;
        let major = release.split('.').next().unwrap_or("");
        if major.is_empty() { Some(0) } else { major.parse().ok() }
    })
}

/// The API level of an Android triple (`aarch64-linux-android35`: 35, 0
/// when it says none), `None` when the triple is not for Android.
fn android_level(triple: &str) -> Option<u16> {
    triple.split('-').skip(1).find_map(|part| {
        let level = part.strip_prefix("androideabi").or_else(|| part.strip_prefix("android"))?;
        if level.is_empty() { Some(0) } else { level.parse().ok() }
    })
}

/// The target a triple names: its architecture, and Windows
/// (`x86_64-pc-windows-msvc`, `x86_64-w64-mingw32`,
/// `aarch64-pc-windows-msvc`, `aarch64-w64-windows-gnu`), macOS
/// (`arm64-apple-macosx14.0`, `x86_64-apple-darwin`), Android with its API
/// level (`aarch64-linux-android35`), FreeBSD with the major version of its
/// release (`x86_64-unknown-freebsd15.1`) or, for any other system, Linux.
/// `None` for an architecture RYVEX does not know, and for a
/// [`foreign_system`].
pub fn triple_target(triple: &str) -> Option<Target> {
    let arch = triple_arch(triple)?;
    if foreign_system(triple).is_some() || refused_arm(triple).is_some() {
        return None;
    }
    if let Some(level) = android_level(triple) {
        return Some(Target::android(arch, level));
    }
    if let Some(version) = freebsd_version(triple) {
        return Some(Target::freebsd(arch, version));
    }
    let os = system_words(triple).find_map(|word| match word {
        "windows" | "win" | "mingw" => Some(Os::Windows),
        "macosx" | "macos" | "darwin" => Some(Os::Macos),
        _ => None,
    });
    Some(Target::new(arch, os.unwrap_or_default()))
}
