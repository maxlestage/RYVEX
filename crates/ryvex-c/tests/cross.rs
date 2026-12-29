//! C for Linux on AArch64, RISC-V, LoongArch64, PowerPC64 and MIPS64 (both
//! byte orders), s390x and SPARC64, run under qemu, and on x86-64 and i686
//! (natively on an x86-64 host, else under qemu), RISC-V 32 and ARMv7:
//!
//! - the calling convention of each at work between ryvex-c and clang: the
//!   two sides of `abi/abi.c` and of `abi/registers.c`, compiled by ryvex-c
//!   (at -O0 and -O2) and by clang in the four combinations, linked by
//!   `ld.lld` with a program that needs no C library. Whatever compiles a
//!   side, the program prints the same: each compiler is the caller and the
//!   callee of every case;
//! - the structures among variable arguments on x86-64 and AArch64, where
//!   `va_list` is not a pointer: the two sides of `abi/variable.c` in the
//!   same way, with the structures ryvex-c passes as the convention does;
//! - on every target, functions with variable arguments given 40 and 100
//!   of them, of mixed types, most on the stack: the two sides of
//!   `abi/many_variable.c` in the same way;
//! - packed structures by value, `abi/packed.c`, on every target but
//!   SPARC64: on x86-64 those with a member out of its alignment go whole
//!   on the stack (the class MEMORY);
//! - `long double`, the binary128 of IEEE 754 on RISC-V 64, LoongArch64,
//!   MIPS64, SPARC64 and s390x: the two sides of `abi/long_double.c` in
//!   the same way, linked statically with the C library of the target and
//!   its libgcc, whose functions both compilers call for its arithmetic
//!   (s390x computes it with its instructions, but its conversions with
//!   `__int128`); and programs that give it to the C library (printf,
//!   `<math.h>`), by ryvex-c and by clang; on s390x also
//!   `abi/long_double_records.c`, and `abi/abi.c` and
//!   `abi/many_variable.c` with their `long double`;
//! - `long double`, the 80-bit type of x87 on x86-64 and i686: the two
//!   sides of `abi/long_double.c`, `abi/long_double_records.c` and
//!   `abi/long_double_edges.c` against clang and against GCC (`gcc -m32`
//!   for i686), and the programs with the C library, natively;
//! - the vectors of GCC (`vector_size`) as arguments, variable ones too
//!   (each compiler's `va_arg` reading what each passes), and results,
//!   the two sides of `abi/vectors.c`, with the structures and unions of
//!   them on every 64-bit target, on every target but i686 and ARMv7,
//!   whose conventions RYVEX refuses for them (SPARC64: the structures
//!   and unions alone), on x86-64 also in a build for AVX2;
//! - the `_Complex` numbers of every type, `abi/complex.c`, on every
//!   target, and their arithmetic, `abi/complex_libc.c`, linked with the
//!   C library and libgcc of each target that has them here. MIPS64 and
//!   SPARC64: clang does not read there some of the variable ones it passes,
//!   and `abi/complex_variable.c` has those that ryvex-c passes to it;
//! - on AArch64, the structures and unions of 16 bytes aligned to 16 by
//!   their members (a `long double` with a `long`, an `__int128`), in even
//!   pairs of registers, `abi/aligned_records.c`;
//! - what the headers and the predefined macros say of each target: the
//!   byte order of `<endian.h>`, the sign of `char`, the sizes;
//! - constructors and destructors of several priorities on x86-64, AArch64
//!   and RISC-V 64, with the C library of the target: the halves of
//!   `windows/c/constructors.c` by either compiler, linked by `ld.lld` and,
//!   on an x86-64 host, by its `cc`, run in the order of clang's program;
//!   on every target, in the static executables RYVEX links alone,
//!   `linux/constructors.c` whole and in two objects, at -O0 and -O2,
//!   printing what clang's program prints;
//! - atomic operations between threads and the floats of a program that
//!   accesses their environment (`linux/threads.c`, `linux/fenv_access.c`,
//!   `linux/fenv_half.c`, `linux/fenv_integers.c`), with the C library of
//!   each target that has one here; the last without one on RISC-V 32.
//!
//! `long double` is left out of the other programs (`-DWIDE=double`) but on
//! s390x, whose processor computes with it: elsewhere a binary128 one
//! calls libgcc, which those programs are not linked with, x86-64 and i686
//! have the files above for theirs, PowerPC64 has one that ryvex-c does not
//! (the double-double of little-endian PowerPC64), and ARMv7 one of 64
//! bits. The programs of clang for ARMv7 call the run-time ABI of ARM
//! for their divisions, which RYVEX writes in the IR
//! ([`ryvex_armv7::aeabi`]). On SPARC64 the
//! structures with a float and an integer in one doubleword, which RYVEX
//! refuses, have integers in the place of their floats, and structures of
//! doubles stand in for those of floats among variable arguments, which
//! clang passes in float registers where `va_arg` does not read them.
//!
//! Big-endian PowerPC64 runs in two conventions: ELFv2 with a 64-bit `long
//! double`, as on musl, linked by `ld.lld` without a C library, and the
//! ELFv1 of glibc, whose programs (`abi.c`, `registers.c` and
//! `libc/long_double.c`) are linked statically with its C library by the
//! `ld` of its cross binutils.
//!
//! - `_FORTIFY_SOURCE=2` with the headers of glibc, at -O0, -O1 and -O2,
//!   on x86-64, i686, RISC-V 64, ARMv7, LoongArch64, s390x and
//!   PowerPC64 (little-endian), linked statically with the C library of
//!   the target: `fortify/checks.c`, which calls the functions the headers
//!   check within the sizes of their objects, prints what clang's program
//!   prints (without the sockets where the C library has no headers of
//!   Linux); `fortify/overflow.c`, which copies past an array of the frame
//!   and past memory of `malloc`, stops with the message of the C library
//!   (`*** buffer overflow detected ***`) where clang's does (from -O1
//!   on), and prints where it does not (-O0, the checks are off there);
//!   `fortify/object_size.c` prints the sizes of objects clang's prints
//!   (`__builtin_object_size` and `__builtin_dynamic_object_size`).
//!
//! - the tables of jumps of a `switch` ([`ryvex_codegen::switches`]) in
//!   code of a fixed address and in position-independent code, on every
//!   target: `c/switches.c` at -O0, -O1 and -O2 prints what clang's prints.
//!
//! - the calls that end a function are jumps at -O2, where the backend writes
//!   them ([`ryvex_ir::siblings`]): `linux/deep_calls.c` goes millions of
//!   calls deep.
//!
//! - the divisions by 0 of AArch64 and RISC-V go on, as in clang's code,
//!   where the options of the target say so: `linux/divisions.c`.
//!
//! - the statements of assembly that jump to labels of the function
//!   ([`ryvex_asm::gotos`]), each a jump itself: `linux/asm_goto.c`.
//!
//! The tests are skipped, with a message, when the tools are missing.

use ryvex_c::{Abi, Arch, Level, Options, Os, Target};
use ryvex_codegen::pic::{self, Model, Position};
use ryvex_codegen::{Backend, Object, elf, linkopt, realign, thumb};
use ryvex_ir::{ByteOrder, Linkage, parse};
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        // Each its own: the tests of a target run at once.
        static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("ryvex-c-cross-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A target and the tools that know it.
#[derive(Clone, Copy)]
struct Machine {
    arch: Arch,
    /// ELFv1 for big-endian PowerPC64 with glibc; the standard ones else.
    abi: Abi,
    /// As a C compiler names it.
    triple: &'static str,
    qemu: &'static str,
    /// What clang needs besides the triple.
    flags: &'static [&'static str],
    /// What the linker needs.
    link: &'static [&'static str],
    /// The processor qemu emulates (`-cpu`), its own by default.
    cpu: Option<&'static str>,
    /// The version of 32-bit ARM and its floats, by its name
    /// ([`ryvex_codegen::arm::Profile::name`]); the default elsewhere.
    arm: &'static str,
}

/// The default profile of ARM, which the targets but ARM have.
const DEFAULT_ARM: &str = "armv7-a+vfp-hf";

const RISCV64: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::Riscv64,
    triple: "riscv64-linux-gnu",
    qemu: "qemu-riscv64",
    flags: &["-fno-pic", "-mno-relax"],
    link: &[],
    cpu: None,
    arm: DEFAULT_ARM,
};
const AARCH64: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::Aarch64,
    triple: "aarch64-linux-gnu",
    qemu: "qemu-aarch64",
    flags: &["-fno-pic"],
    link: &[],
    cpu: None,
    arm: DEFAULT_ARM,
};
/// For the code of a system: the general registers alone, and accesses that
/// are aligned.
const AARCH64_SYSTEM: Machine = Machine { flags: &["-fno-pic", "-mgeneral-regs-only", "-mstrict-align"], ..AARCH64 };
const X86_64: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::X86_64,
    triple: "x86_64-linux-gnu",
    qemu: "qemu-x86_64",
    flags: &["-fno-pic"],
    link: &[],
    cpu: None,
    arm: DEFAULT_ARM,
};
/// x86-64 with AVX2: clang with `-mavx2`, ryvex-c for x86-64-v3, the
/// vectors of 32 bytes in ymm registers.
const X86_64_AVX2: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::X86_64,
    triple: "x86_64-linux-gnu",
    qemu: "qemu-x86_64",
    flags: &["-fno-pic", "-mavx2"],
    link: &[],
    cpu: None,
    arm: DEFAULT_ARM,
};
const LOONGARCH64: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::Loongarch64,
    triple: "loongarch64-linux-gnu",
    qemu: "qemu-loongarch64",
    flags: &["-fno-pic"],
    link: &[],
    cpu: None,
    arm: DEFAULT_ARM,
};
/// The functions of clang want a TOC pointer, which the code of the backend
/// does not have: the linker gives each call what the callee needs, without
/// the instructions of POWER10, which the processor of qemu does not have.
const PPC64LE: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::Ppc64le,
    triple: "powerpc64le-linux-gnu",
    qemu: "qemu-ppc64le",
    flags: &["-fno-pic"],
    link: &["--no-power10-stubs"],
    cpu: None,
    arm: DEFAULT_ARM,
};
const MIPS64EL: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::Mips64el,
    triple: "mips64el-linux-gnuabi64",
    qemu: "qemu-mips64el",
    flags: &["-mcpu=mips64r2"],
    link: &[],
    cpu: None,
    arm: DEFAULT_ARM,
};
const MIPS64: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::Mips64,
    triple: "mips64-linux-gnuabi64",
    qemu: "qemu-mips64",
    flags: &["-mcpu=mips64r2"],
    link: &[],
    cpu: None,
    arm: DEFAULT_ARM,
};
/// The z196 that RYVEX compiles for: without its vector facility, which
/// some builds of clang assume by default (Ubuntu's), a vector is passed
/// by reference, not in a vector register.
const S390X: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::S390x,
    triple: "s390x-linux-gnu",
    qemu: "qemu-s390x",
    flags: &["-march=z196"],
    link: &[],
    cpu: None,
    arm: DEFAULT_ARM,
};
/// Big-endian PowerPC64 with the ELFv2 convention and a `long double` of
/// 64 bits, as on musl (whose triple wants the headers of musl).
const PPC64: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::Ppc64,
    triple: "powerpc64-linux-gnu",
    qemu: "qemu-ppc64",
    flags: &["-fno-pic", "-mabi=elfv2", "-mlong-double-64"],
    link: &["--no-power10-stubs"],
    cpu: None,
    arm: DEFAULT_ARM,
};
/// Big-endian PowerPC64 with the ELFv1 convention of glibc (clang's own
/// for the triple), and the 64-bit `long double` its C library has as an
/// option: linked by the `ld` of the cross binutils, as ld.lld does not
/// link ELFv1, with that C library, which gives the entry.
const PPC64_ELFV1: Machine = Machine {
    abi: Abi::Elfv1,
    arch: Arch::Ppc64,
    triple: "powerpc64-linux-gnu",
    qemu: "qemu-ppc64",
    flags: &["-fno-pic"],
    link: &[],
    cpu: None,
    arm: DEFAULT_ARM,
};
const SPARC64: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::Sparc64,
    triple: "sparc64-linux-gnu",
    qemu: "qemu-sparc64",
    flags: &["-fno-pic"],
    link: &[],
    cpu: None,
    arm: DEFAULT_ARM,
};
/// System V i386; an x86-64 Linux host runs its programs itself.
const I686: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::I686,
    triple: "i686-linux-gnu",
    qemu: "qemu-i386",
    flags: &["-fno-pic"],
    link: &[],
    cpu: None,
    arm: DEFAULT_ARM,
};
/// RISC-V 32 with the ILP32D convention.
const RISCV32: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::Riscv32,
    triple: "riscv32-unknown-linux-gnu",
    qemu: "qemu-riscv32",
    flags: &["-fno-pic", "-mno-relax", "-march=rv32imafd", "-mabi=ilp32d"],
    link: &[],
    cpu: None,
    arm: DEFAULT_ARM,
};
/// ARMv7-A in the A32 instruction set, VFPv3-D16, the hard-float EABI.
const ARMV7: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::Armv7,
    triple: "armv7-unknown-linux-gnueabihf",
    qemu: "qemu-arm",
    flags: &["-fno-pic", "-mfloat-abi=hard", "-mfpu=vfpv3-d16", "-marm"],
    link: &[],
    cpu: None,
    arm: DEFAULT_ARM,
};

/// ARMv7 as [`ARMV7`], clang's objects in Thumb-2 (`-mthumb`).
const ARMV7_THUMB: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::Armv7,
    triple: "armv7-unknown-linux-gnueabihf",
    qemu: "qemu-arm",
    flags: &["-fno-pic", "-mfloat-abi=hard", "-mfpu=vfpv3-d16", "-mthumb"],
    link: &[],
    cpu: None,
    arm: DEFAULT_ARM,
};

/// ARMv7 as [`ARMV7`], named as Debian's armhf, whose C library and
/// libgcc the programs that need them are linked with.
const ARMV7_GLIBC: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::Armv7,
    triple: "arm-linux-gnueabihf",
    qemu: "qemu-arm",
    flags: &["-march=armv7-a", "-fno-pic", "-mfloat-abi=hard", "-mfpu=vfpv3-d16", "-marm"],
    link: &[],
    cpu: None,
    arm: DEFAULT_ARM,
};

/// [`ARMV7_GLIBC`] with clang's objects in Thumb-2.
const ARMV7_GLIBC_THUMB: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::Armv7,
    triple: "arm-linux-gnueabihf",
    qemu: "qemu-arm",
    flags: &["-march=armv7-a", "-fno-pic", "-mfloat-abi=hard", "-mfpu=vfpv3-d16", "-mthumb"],
    link: &[],
    cpu: None,
    arm: DEFAULT_ARM,
};

/// The older versions of 32-bit ARM ([`ryvex_codegen::arm`]), named as
/// clang reads their triples, on the processors of qemu that have no more
/// than they do: ARMv4T without VFP (`arm-linux-gnueabi`) on the TI925T,
/// ARMv5TE without VFP on the ARM926EJ-S, ARMv6 with VFPv2 in both
/// conventions of floats on the ARM1136JF-S, ARMv6KZ
/// (`arm-linux-gnueabihf`) on the ARM1176JZF-S. clang is told the version
/// and the unit of floats too: that of Debian and Ubuntu reads
/// `arm-linux-gnueabi` as ARMv5TE and `arm-linux-gnueabihf` as ARMv7-A.
const ARMV4T: Machine = Machine {
    abi: Abi::Standard,
    arch: Arch::Armv7,
    triple: "arm-linux-gnueabi",
    qemu: "qemu-arm",
    flags: &["-fno-pic", "-marm", "-march=armv4t", "-mfloat-abi=soft"],
    link: &[],
    cpu: Some("ti925t"),
    arm: "armv4t",
};

const ARMV5TE: Machine = Machine {
    triple: "armv5te-linux-gnueabi",
    flags: &["-fno-pic", "-marm", "-march=armv5te", "-mfloat-abi=soft"],
    cpu: Some("arm926"),
    arm: "armv5te",
    ..ARMV4T
};

const ARMV6: Machine = Machine {
    triple: "armv6-linux-gnueabihf",
    flags: &["-fno-pic", "-marm", "-march=armv6", "-mfpu=vfpv2", "-mfloat-abi=hard"],
    cpu: Some("arm1136"),
    arm: "armv6+vfp-hf",
    ..ARMV4T
};

const ARMV6_SOFTFP: Machine = Machine {
    triple: "armv6-linux-gnueabi",
    flags: &["-fno-pic", "-marm", "-march=armv6", "-mfpu=vfpv2", "-mfloat-abi=softfp"],
    cpu: Some("arm1136"),
    arm: "armv6+vfp",
    ..ARMV4T
};

const ARMV6KZ: Machine = Machine {
    triple: "arm-linux-gnueabihf",
    flags: &["-fno-pic", "-marm", "-march=armv6kz", "-mfpu=vfpv2", "-mfloat-abi=hard"],
    cpu: Some("arm1176"),
    arm: "armv6kz+vfp-hf",
    ..ARMV4T
};

/// ARMv5TE named as Debian's armel, whose C library and libgcc (for
/// ARMv5TE, without VFP) the programs that need them are linked with.
const ARMV5TE_GLIBC: Machine = Machine { triple: "arm-linux-gnueabi", ..ARMV5TE };

/// ARMv4T with that C library, run on the ARM926EJ-S, which it needs.
const ARMV4T_GLIBC: Machine = Machine { cpu: Some("arm926"), ..ARMV4T };

/// The major version of a clang: 21 of `clang version 21.1.8`.
fn major_version(clang: &str) -> u32 {
    let out = Command::new(clang).arg("--version").output().expect("clang --version");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let number = text.split("version ").nth(1).and_then(|v| v.split('.').next()).and_then(|v| v.parse().ok());
    number.unwrap_or_else(|| panic!("no version in {text}"))
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

impl Machine {
    fn name(self) -> &'static str {
        if self.arm != DEFAULT_ARM {
            self.arm
        } else if self.abi == Abi::Elfv1 {
            "ppc64-elfv1"
        } else if self.avx2() {
            "x86_64-avx2"
        } else if self.system_code() {
            "aarch64-system"
        } else {
            self.arch.name()
        }
    }

    /// Whether the programs are for a processor with AVX2 (x86-64-v3).
    fn avx2(self) -> bool {
        self.flags.contains(&"-mavx2")
    }

    /// Whether the programs are those of [`AARCH64_SYSTEM`].
    fn system_code(self) -> bool {
        self.flags.contains(&"-mstrict-align")
    }

    fn options(self, level: Level, defines: &[&str]) -> Options {
        let target = Target { abi: self.abi, ..Target::new(self.arch, Os::Linux) };
        let mut options = Options::for_target(target, level);
        for d in defines {
            options.define(d);
        }
        options
    }

    /// The profile of ARM of the target.
    fn profile(self) -> ryvex_codegen::arm::Profile {
        ryvex_codegen::arm::Profile::parse_name(self.arm).expect("a profile")
    }

    fn backend(self, m: &ryvex_ir::Module) -> Object {
        ryvex_codegen::arm::with(self.profile(), || self.backend_of_profile(m))
    }

    fn backend_of_profile(self, m: &ryvex_ir::Module) -> Object {
        if self.abi == Abi::Elfv1 {
            return ryvex_ppc64::Ppc64Elfv1.compile(m).unwrap_or_else(|e| panic!("{}: backend: {e}", self.name()));
        }
        match self.arch {
            Arch::X86_64 => ryvex_x64::X64.compile(m),
            Arch::Aarch64 => ryvex_a64::A64.compile(m),
            Arch::Riscv64 => ryvex_rv64::Rv64.compile(m),
            Arch::Loongarch64 => ryvex_la64::La64.compile(m),
            Arch::Ppc64le => ryvex_ppc64::Ppc64.compile(m),
            Arch::Mips64el => ryvex_mips64::Mips64el.compile(m),
            Arch::Mips64 => ryvex_mips64::Mips64.compile(m),
            Arch::Ppc64 => ryvex_ppc64::Ppc64be.compile(m),
            Arch::Sparc64 => ryvex_sparc64::Sparc64.compile(m),
            Arch::I686 => ryvex_x86::I686.compile(m),
            Arch::Riscv32 => ryvex_rv32::Rv32.compile(m),
            Arch::Armv7 if !self.profile().hard_float => ryvex_armv7::Armv7Softfp.compile(m),
            Arch::Armv7 => ryvex_armv7::Armv7.compile(m),
            _ => ryvex_s390x::S390x.compile(m),
        }
        .unwrap_or_else(|e| panic!("{}: backend: {e}", self.name()))
    }

    /// The entry of a program whose `main` returns its status.
    fn start(self) -> ryvex_codegen::CompiledFunction {
        match self.arch {
            Arch::X86_64 => ryvex_x64::start(true),
            Arch::Aarch64 => ryvex_a64::start(true),
            Arch::Riscv64 => ryvex_rv64::start(true),
            Arch::Loongarch64 => ryvex_la64::start(true),
            Arch::Ppc64le => ryvex_ppc64::start(true),
            Arch::Mips64el => ryvex_mips64::start_in(ByteOrder::Little, true),
            Arch::Mips64 => ryvex_mips64::start_in(ByteOrder::Big, true),
            Arch::Ppc64 => ryvex_ppc64::start_in(ByteOrder::Big, true),
            Arch::Sparc64 => ryvex_sparc64::start(true),
            Arch::I686 => ryvex_x86::start(true),
            Arch::Riscv32 => ryvex_rv32::start(true),
            Arch::Armv7 => ryvex_armv7::start(true),
            _ => ryvex_s390x::start(true),
        }
    }

    /// A C file compiled by ryvex-c, as an ELF object.
    fn by_ryvex(self, path: &Path, level: Level, defines: &[&str]) -> Vec<u8> {
        use ryvex_codegen::cpu::{self, Features};
        // The macros of the processor too (`__AVX__`, `__AVX2__`), as
        // clang predefines them with -mavx2.
        let features = match self {
            _ if self.avx2() => Features::X86_64_V3,
            _ if self.system_code() => Features::NO_SSE.aligned(),
            _ => cpu::current(),
        };
        cpu::with(features, || {
            ryvex_codegen::arm::with(self.profile(), || {
                let c = ryvex_c::compile_unit(path, &self.options(level, defines))
                    .unwrap_or_else(|e| panic!("{} for {}: {e}", path.display(), self.name()));
                elf::write_object(&self.backend(&c.module)).unwrap()
            })
        })
    }

    /// A clang that compiles for the target, among those installed.
    fn clang(self) -> Option<&'static str> {
        let dir = TempDir::new(&format!("probe-{}", self.name()));
        std::fs::write(dir.0.join("c.c"), "int f(void) { return 1; }\n").unwrap();
        let target = format!("--target={}", self.triple);
        ["clang", "clang-21", "clang-20", "clang-19", "clang-18", "clang-17"].into_iter().find(|c| {
            Command::new(c)
                .current_dir(&dir.0)
                .args([target.as_str(), "-c", "c.c", "-o", "c.o"])
                .args(self.flags)
                .output()
                .is_ok_and(|o| o.status.success())
        })
    }

    /// How a reference compiler is told the target: the triple for clang,
    /// the width of x86 for GCC (`gcc`, which compiles for the host), and
    /// the C of GCC and clang (C17 with its extensions). GCC for i686
    /// computes `double` and `float` with SSE2, as clang and ryvex-c do,
    /// not with the excess precision of x87 (`FLT_EVAL_METHOD` 2), which
    /// gives other bits; the convention is the same.
    fn reference(self, compiler: &str) -> Vec<String> {
        let mut args = vec!["-std=gnu17".to_string()];
        if compiler.starts_with("gcc") && self.arch == Arch::I686 {
            args.extend(["-m32", "-msse2", "-mfpmath=sse"].map(String::from));
        } else if compiler.starts_with("gcc") {
            args.push("-m64".into());
        } else {
            args.push(format!("--target={}", self.triple));
        }
        args.extend(self.flags.iter().map(|f| f.to_string()));
        args
    }

    /// A C file compiled by clang (or GCC on x86-64 and i686). No guard of
    /// the stack: there is no C library to hold its value.
    fn by_clang(self, clang: &str, path: &Path, defines: &[&str]) -> Vec<u8> {
        let dir = TempDir::new(&format!("clang-{}", self.name()));
        let o = dir.0.join("c.o");
        let out = Command::new(clang)
            .args(self.reference(clang))
            .args(["-O1", "-ffreestanding", "-fno-stack-protector", "-w", "-c"])
            .args(defines.iter().map(|d| format!("-D{d}")))
            .arg(path)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert!(out.status.success(), "{clang} for {}: {}", self.name(), String::from_utf8_lossy(&out.stderr));
        std::fs::read(&o).unwrap()
    }

    /// Whether pointers have 32 bits: `long` and `size_t` too.
    fn ilp32(self) -> bool {
        matches!(self.arch, Arch::I686 | Arch::Riscv32 | Arch::Armv7)
    }

    /// What a program needs where there is no C library: the entry, which
    /// calls `main`, `write` and `exit` as requests to the system, `memcpy`
    /// and the like, which a compiler may call for a structure (with the
    /// `size_t` of the target).
    fn system(self) -> Vec<u8> {
        let write = if self.ilp32() {
            "export fn @write(i32, ptr, i32) -> i32 {\nb0:\n  v0:i32 = param 0\n  v1:ptr = param 1\n  \
             v2:i32 = param 2\n  v3:i64 = zext v2\n  v4:i64 = sys write(v0, v1, v3)\n  v5:i32 = trunc v4\n  \
             ret v5\n}\n"
        } else {
            "export fn @write(i32, ptr, i64) -> i64 {\nb0:\n  v0:i32 = param 0\n  v1:ptr = param 1\n  \
             v2:i64 = param 2\n  v3:i64 = sys write(v0, v1, v2)\n  ret v3\n}\n"
        };
        let mut system = parse::module(&format!(
            r#"{write}
export fn @exit(i32) {{
b0:
  v0:i32 = param 0
  sys exit(v0)
  trap
}}
"#,
        ))
        .unwrap();
        if self.arch == Arch::Armv7 {
            system.functions.extend(ryvex_codegen::arm::with(self.profile(), ryvex_armv7::aeabi).functions);
        } else if self.ilp32() {
            system.functions.extend(parse::module(&int64_support()).unwrap().functions);
        }
        // Every function of the runtime, whether this module calls it or
        // not: the code of clang may.
        let rt = if self.ilp32() { ryvex_codegen::runtime::module_32() } else { ryvex_codegen::runtime::module() };
        for f in rt.functions {
            if !system.defines(&f.name) {
                system.functions.push(f);
            }
        }
        let mut obj = self.backend(&system);
        for f in &mut obj.functions {
            f.linkage = Linkage::Export;
        }
        obj.functions.insert(0, self.start());
        elf::write_object(&obj).unwrap()
    }

    /// Links objects with `ld.lld` and runs the program under qemu: what it
    /// printed and its status.
    fn run(self, name: &str, objects: &[&[u8]]) -> (String, Option<i32>) {
        let dir = TempDir::new(&format!("{}-{name}", self.name()));
        let mut lld = Command::new("ld.lld");
        lld.current_dir(&dir.0);
        for (i, o) in objects.iter().enumerate() {
            let file = format!("{i}.o");
            std::fs::write(dir.0.join(&file), o).unwrap();
            lld.arg(file);
        }
        let out = lld.args(self.link).args(["-o", "program"]).output().unwrap();
        assert!(out.status.success(), "{} {name}: ld.lld: {}", self.name(), String::from_utf8_lossy(&out.stderr));
        let program = dir.0.join("program");
        let out = self.command(&program).output().unwrap();

        (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code())
    }

    /// Links objects with the C library of the target, statically, clang
    /// driving the link, and runs the program under qemu: what it printed
    /// and its status.
    fn run_with_libc(self, name: &str, objects: &[&[u8]], libc: &Libc) -> (String, Option<i32>) {
        let dir = TempDir::new(&format!("{}-{name}", self.name()));
        let mut link = Command::new(libc.clang);
        link.current_dir(&dir.0).args(&libc.flags).envs(libc.env.iter().map(|(k, v)| (k, v)));
        for (i, o) in objects.iter().enumerate() {
            let file = format!("{i}.o");
            std::fs::write(dir.0.join(&file), o).unwrap();
            link.arg(file);
        }
        let out = link.args(["-o", "program"]).output().unwrap();
        assert!(out.status.success(), "{} {name}: link: {}", self.name(), String::from_utf8_lossy(&out.stderr));
        let program = dir.0.join("program");
        let out = self.command(&program).output().unwrap();
        (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code())
    }

    /// How its programs are linked with its C library ([`Libc`]), if that
    /// library is installed; says what is missing.
    fn libc(self, clang: &'static str) -> Option<Libc> {
        let usr = cross_usr();
        if self.arch == Arch::X86_64 && self.qemu().is_none() {
            // The host's own C library.
            if !Path::new("/usr/lib/x86_64-linux-gnu/libc.a").exists() {
                eprintln!("no static C library of the host (libc6-dev): skipped");
                return None;
            }
            let flags = [format!("--target={}", self.triple), "-static".into(), "-fuse-ld=lld".into()];
            return Some(Libc { clang, flags: flags.to_vec(), env: vec![], math: vec!["-lm".into()] });
        }
        if !usr.join("lib/gcc-cross").join(self.triple).is_dir() || !usr.join(self.triple).join("lib").is_dir() {
            eprintln!(
                "no C library for {} under {}: skipped (libgcc-13-dev-ARCH-cross and libc6-dev-ARCH-cross, or \
                 RYVEX_CROSS_ROOT)",
                self.triple,
                usr.display()
            );
            return None;
        }
        let mut flags = vec![
            format!("--target={}", self.triple),
            format!("--gcc-toolchain={}", usr.display()),
            format!("--sysroot={}", usr.join(self.triple).display()),
            "-static".to_string(),
        ];
        let mut env = vec![];
        if self.arch == Arch::Sparc64 || self.abi == Abi::Elfv1 {
            // ld.lld does not know the relocations of the thread-local
            // variables of the C library of SPARC64, nor those of the code
            // model of its libgcc, nor ELFv1: the `ld` of binutils links
            // them, with its own libraries where it was unpacked.
            let ld = usr.join("bin").join(format!("{}-ld", self.triple));
            if !ld.exists() {
                eprintln!("no {} (binutils-{}): skipped", ld.display(), self.triple);
                return None;
            }
            flags.push(format!("--ld-path={}", ld.display()));
            let libs = usr.join(format!("lib/{}-linux-gnu", std::env::consts::ARCH));
            if libs.is_dir() {
                env.push(("LD_LIBRARY_PATH".to_string(), libs.display().to_string()));
            }
        } else {
            flags.push("-fuse-ld=lld".into());
        }
        if matches!(self.arch, Arch::Mips64 | Arch::Mips64el) {
            // The C library of MIPS asks for an executable stack.
            flags.push("-Wl,-z,execstack".into());
        }
        flags.extend(self.link.iter().map(|f| format!("-Wl,{f}")));
        let math = math_library(&usr.join(self.triple).join("lib"));
        Some(Libc { clang, flags, env, math })
    }

    /// The command that runs a program: under qemu (on the processor of the
    /// target, when it names one), or itself.
    fn command(self, program: &Path) -> Command {
        let Some(qemu) = self.qemu() else { return Command::new(program) };
        let mut c = Command::new(qemu);
        if let Some(cpu) = self.cpu {
            c.args(["-cpu", cpu]);
        }
        c.arg(program);
        c
    }

    /// The emulator that runs the programs; none for those of x86-64 and
    /// i686 on an x86-64 Linux host, which runs them itself.
    fn qemu(self) -> Option<&'static str> {
        let native =
            matches!(self.arch, Arch::X86_64 | Arch::I686) && cfg!(all(target_arch = "x86_64", target_os = "linux"));
        (!native).then_some(self.qemu)
    }

    /// False, with a message, when the tools of the target are missing.
    fn tools(self) -> Option<&'static str> {
        if !have("ld.lld") || self.qemu().is_some_and(|q| !have(q)) {
            eprintln!("no ld.lld or no {}: skipped", self.qemu);
            return None;
        }
        let clang = self.clang();
        if clang.is_none() {
            eprintln!("no clang for {}: skipped", self.triple);
        }
        clang
    }
}

/// How the programs of a target are linked with its C library: statically,
/// by clang, against the libraries of a cross toolchain, those of Debian's
/// packages `libgcc-13-dev-ARCH-cross` and `libc6-dev-ARCH-cross`, under
/// `/usr` (`usr/lib/gcc-cross/TRIPLE` and `usr/TRIPLE`), or under
/// `$RYVEX_CROSS_ROOT/usr` where they were unpacked elsewhere.
struct Libc {
    clang: &'static str,
    /// The flags of the link, before the objects.
    flags: Vec<String>,
    /// The environment of clang: where a cross `ld` unpacked under
    /// `RYVEX_CROSS_ROOT` finds its own libraries.
    env: Vec<(String, String)>,
    /// What links the math library, after the objects.
    math: Vec<String>,
}

/// What links the math library of a cross toolchain: `-lm`, but where
/// `libm.a` is a script of the linker that names others under `/usr` and
/// the packages were unpacked elsewhere: those others.
fn math_library(dir: &Path) -> Vec<String> {
    let bytes = std::fs::read(dir.join("libm.a")).unwrap_or_default();
    if std::env::var_os("RYVEX_CROSS_ROOT").is_none() || !bytes.starts_with(b"/* GNU ld script") {
        return vec!["-lm".into()];
    }
    let script = String::from_utf8_lossy(&bytes);
    let names = script.split_whitespace().filter(|w| w.ends_with(".a"));
    names.map(|w| dir.join(Path::new(w).file_name().unwrap()).display().to_string()).collect()
}

/// The directory of the libraries of a cross toolchain: `/usr`, or
/// `$RYVEX_CROSS_ROOT/usr`.
fn cross_usr() -> PathBuf {
    Path::new(&std::env::var("RYVEX_CROSS_ROOT").unwrap_or_else(|_| "/".into())).join("usr")
}

/// The functions of 64-bit integers clang calls on the targets of 32 bits,
/// which its library (compiler-rt or libgcc) has: written in the IR, which
/// the backends of RYVEX compile with their own.
fn int64_support() -> String {
    let mut text = String::new();
    let two = [("__divdi3", "sdiv"), ("__udivdi3", "udiv"), ("__moddi3", "srem"), ("__umoddi3", "urem")];
    for (name, op) in two {
        text += &format!(
            "export fn @{name}(i64, i64) -> i64 {{\nb0:\n  v0:i64 = param 0\n  v1:i64 = param 1\n  \
             v2:i64 = {op} v0, v1\n  ret v2\n}}\n"
        );
    }
    let one = [
        ("__fixsfdi", "f32", "fptosi", "i64"),
        ("__fixdfdi", "f64", "fptosi", "i64"),
        ("__fixunssfdi", "f32", "fptoui", "i64"),
        ("__fixunsdfdi", "f64", "fptoui", "i64"),
        ("__floatdisf", "i64", "sitofp", "f32"),
        ("__floatdidf", "i64", "sitofp", "f64"),
        ("__floatundisf", "i64", "uitofp", "f32"),
        ("__floatundidf", "i64", "uitofp", "f64"),
    ];
    for (name, from, op, to) in one {
        text += &format!(
            "export fn @{name}({from}) -> {to} {{\nb0:\n  v0:{from} = param 0\n  v1:{to} = {op} v0\n  ret v1\n}}\n"
        );
    }
    text
}

fn source(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/abi").join(name)
}

/// The lines that differ, for a message a reader can use.
fn difference(got: &str, wanted: &str) -> String {
    let (g, w): (Vec<&str>, Vec<&str>) = (got.lines().collect(), wanted.lines().collect());
    let mut text = format!("{} lines for {}\n", g.len(), w.len());
    let differing = (0..g.len().max(w.len())).filter(|&i| g.get(i) != w.get(i));
    for i in differing.take(12) {
        text.push_str(&format!("  got {:?}, wanted {:?}\n", g.get(i).unwrap_or(&""), w.get(i).unwrap_or(&"")));
    }
    text
}

/// The two sides of a file by both compilers, in the four combinations.
/// The number of checks of a run.
fn both_ways(m: Machine, clang: &str, file: &str, least: usize) -> usize {
    both_ways_with(m, clang, file, least, None)
}

/// The same, linked with the C library of the target when there is one
/// (`write`, `exit` and the entry are then its own), or else with
/// [`Machine::system`].
fn both_ways_with(m: Machine, clang: &str, file: &str, least: usize, libc: Option<&Libc>) -> usize {
    both_ways_defined(m, clang, file, least, libc, &["WIDE=double"])
}

/// The same, each side compiled with `defines` (and side A with
/// `SIDE_A`).
fn both_ways_defined(
    m: Machine,
    clang: &str,
    file: &str,
    least: usize,
    libc: Option<&Libc>,
    defines: &[&str],
) -> usize {
    let path = source(file);
    let side_a: Vec<&str> = std::iter::once("SIDE_A").chain(defines.iter().copied()).collect();
    let sides: [&[&str]; 2] = [&side_a, defines];
    let system = if libc.is_none() { m.system() } else { vec![] };
    let support = |level| m.by_ryvex(&source("bare_support.c"), level, &[]);
    let by_clang: Vec<Vec<u8>> = sides.iter().map(|defines| m.by_clang(clang, &path, defines)).collect();
    // The conversions of floats of 16 bits, which the code of clang calls.
    let halves = file.starts_with("half").then(|| m.by_ryvex(&source("half_support.c"), Level::O2, &[]));
    let run = |name: &str, objects: [&[u8]; 4]| {
        let mut objects = objects.to_vec();
        objects.extend(halves.as_deref());
        match libc {
            Some(libc) => m.run_with_libc(name, &objects[1..], libc),
            None => m.run(name, &objects),
        }
    };
    // Both sides by clang: what the others must print.
    // Each file has its own programs: the tests of a target run at once.
    let stem = file.trim_end_matches(".c");
    let (wanted, status) = run(&format!("{stem}-cc"), [&system, &support(Level::O0), &by_clang[0], &by_clang[1]]);
    let lines = wanted.lines().count();
    assert!(lines >= least, "{} {file}: {lines} lines:\n{wanted}", m.name());
    assert_eq!(status, Some((lines % 100 + 1) as i32), "{} {file}", m.name());
    for level in [Level::O0, Level::O2] {
        let by_ryvex: Vec<Vec<u8>> = sides.iter().map(|defines| m.by_ryvex(&path, level, defines)).collect();
        for (a, b) in [(true, false), (false, true), (true, true)] {
            let pick = |ryvex: bool, side: usize| if ryvex { &by_ryvex[side] } else { &by_clang[side] };
            let who = |ryvex: bool| if ryvex { "ryvex-c" } else { clang };
            let name = format!("{stem}-{level:?}-{}{}", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
            let (got, code) = run(&name, [&system, &support(level), pick(a, 0), pick(b, 1)]);
            assert!(
                got == wanted,
                "{} {file} at {level:?}: side A by {}, side B by {}: {}",
                m.name(),
                who(a),
                who(b),
                difference(&got, &wanted)
            );
            assert_eq!(code, status, "{} {file} {name}", m.name());
        }
    }
    lines
}

fn calling_convention(m: Machine) {
    let Some(clang) = m.tools() else { return };
    // s390x computes with its `long double` without libgcc: `abi.c` has it.
    let wide: &[&str] = if m.arch == Arch::S390x { &[] } else { &["WIDE=double"] };
    let checks = both_ways_defined(m, clang, "abi.c", 600, None, wide) + both_ways(m, clang, "registers.c", 640);
    eprintln!("{}: {checks} checks, each in both directions at -O0 and -O2, against {clang}", m.name());
}

/// The same with the C library of the target, which gives the entry: for
/// ELFv1, whose objects RYVEX does not link with its own entry.
fn calling_convention_with_libc(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let Some(libc) = m.libc(clang) else { return };
    let checks =
        both_ways_with(m, clang, "abi.c", 600, Some(&libc)) + both_ways_with(m, clang, "registers.c", 640, Some(&libc));
    eprintln!("{}: {checks} checks, each in both directions at -O0 and -O2, against {clang}", m.name());
}

/// What the headers say of each target, read with the C library of the
/// host where the target has none: the byte order of `<endian.h>`, the sign
/// of `char` in the language and in `#if`, the sizes.
#[test]
fn headers_and_types_of_each_target() {
    if !Path::new("/usr/include/endian.h").exists() {
        eprintln!("no headers of a C library: skipped");
        return;
    }
    let text = r#"
#include <endian.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

_Static_assert(BIG_ENDIAN != LITTLE_ENDIAN, "the two orders");
_Static_assert(BYTE_ORDER == (BIG ? BIG_ENDIAN : LITTLE_ENDIAN), "BYTE_ORDER");
_Static_assert(__BYTE_ORDER == BYTE_ORDER && __FLOAT_WORD_ORDER == BYTE_ORDER, "__BYTE_ORDER");
_Static_assert((__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__) == BIG, "__BYTE_ORDER__");
_Static_assert((CHAR_MIN < 0) == SIGNED && ((char)-1 < 0) == SIGNED, "char");
_Static_assert(('\xff' < 0) == SIGNED && '\xff' == (char)0xff, "a character");
_Static_assert(CHAR_MAX == (SIGNED ? 127 : 255) && SCHAR_MIN == -128, "limits");
#if ILP32
_Static_assert(sizeof(long) == 4 && sizeof(void *) == 4 && sizeof(size_t) == 4, "ILP32");
_Static_assert(sizeof(ptrdiff_t) == 4 && sizeof(intptr_t) == 4 && sizeof(intmax_t) == 8, "ILP32");
_Static_assert(__WORDSIZE == 32 && sizeof(int64_t) == 8 && _Alignof(max_align_t) == (QUAD ? 16 : 8), "words");
_Static_assert(INT64_MAX == 0x7fffffffffffffffLL && SIZE_MAX == 0xffffffffu && LONG_MAX == 0x7fffffffL, "limits");
#else
_Static_assert(sizeof(long) == 8 && sizeof(void *) == 8 && sizeof(size_t) == 8, "LP64");
_Static_assert(__WORDSIZE == 64 && sizeof(off_t) == 8 && sizeof(int64_t) == 8, "words");
#endif
_Static_assert(sizeof(wchar_t) == 4 && ((wchar_t)-1 < 0) == !UNSIGNED_WCHAR, "wchar_t");
#if X87
_Static_assert(sizeof(long double) == (ILP32 ? 12 : 16) && _Alignof(long double) == (ILP32 ? 4 : 16), "x87");
_Static_assert(__LDBL_MANT_DIG__ == 64 && __LDBL_MAX_EXP__ == 16384 && __LDBL_MIN_EXP__ == -16381, "x87");
_Static_assert(__SIZEOF_LONG_DOUBLE__ == sizeof(long double) && __LDBL_DIG__ == 18, "x87");
#else
_Static_assert(sizeof(long double) == (QUAD ? 16 : 8) && (!QUAD || _Alignof(long double) == QUAD), "long double");
#endif
#if X87
#elif QUAD
_Static_assert(__LDBL_MANT_DIG__ == 113 && __SIZEOF_LONG_DOUBLE__ == 16 && _Alignof(max_align_t) == QUAD, "binary128");
_Static_assert(sizeof(max_align_t) == 16 + QUAD, "max_align_t");
#else
_Static_assert(__LDBL_MANT_DIG__ == 53 && __SIZEOF_LONG_DOUBLE__ == 8, "long double");
#endif
#if ('\xff' < 0) != SIGNED || ('\377' < 0) != SIGNED || 'a' != 97
#error a character constant in the preprocessor
#endif
#if defined(__CHAR_UNSIGNED__) == SIGNED
#error __CHAR_UNSIGNED__
#endif
#if BYTE_ORDER != (BIG ? BIG_ENDIAN : LITTLE_ENDIAN)
#error BYTE_ORDER in the preprocessor
#endif
"#;
    // (target, big-endian, signed char)
    for (m, big, signed) in [
        (ARMV7, false, false),
        (X86_64, false, true),
        (I686, false, true),
        (RISCV32, false, false),
        (RISCV64, false, false),
        (LOONGARCH64, false, true),
        (PPC64LE, false, false),
        (MIPS64EL, false, true),
        (MIPS64, true, true),
        (S390X, true, false),
        (PPC64, true, false),
        (SPARC64, true, true),
    ] {
        let defines = [
            format!("BIG={}", u8::from(big)),
            format!("SIGNED={}", u8::from(signed)),
            format!("ILP32={}", u8::from(m.ilp32())),
            format!("UNSIGNED_WCHAR={}", u8::from(m.arch == Arch::Armv7)),
            // The alignment of a binary128 `long double`, 0 for none.
            format!(
                "QUAD={}",
                match m.arch {
                    Arch::Riscv64
                    | Arch::Loongarch64
                    | Arch::Mips64
                    | Arch::Mips64el
                    | Arch::Sparc64
                    | Arch::Riscv32 => 16,
                    Arch::S390x => 8,
                    _ => 0,
                }
            ),
            format!("X87={}", u8::from(matches!(m.arch, Arch::X86_64 | Arch::I686))),
        ];
        let defines: Vec<&str> = defines.iter().map(String::as_str).collect();
        ryvex_c::compile_str("headers.c", text, &m.options(Level::O0, &defines))
            .unwrap_or_else(|e| panic!("{}: {e}", m.name()));
    }
}

/// The structures `va_arg` reads out of the save areas of x86-64 and
/// AArch64, and the ones a call puts there or on the stack; on i686 and
/// RISC-V 32, out of the words of the stack and of the registers saved
/// next to them.
fn variable_structures(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let checks = both_ways(m, clang, "variable.c", 150);
    eprintln!("{}: {checks} checks, each in both directions at -O0 and -O2, against {clang}", m.name());
}

/// Functions with variable arguments given 40 and 100 of them, of mixed
/// types (`long`, `int`, `double`, structures of 8 and 16 bytes, `long
/// double`), most on the stack, after named parameters some of which are on
/// the stack too: the two sides of `abi/many_variable.c`, which call each
/// other, their own side and through pointers, and read a `va_list` the
/// other compiler made. `long double` is a `double` where ryvex-c does not
/// have the type of clang (PowerPC64) and on SPARC64. ELFv1 is linked with
/// its C library.
fn many_variable_arguments(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let libc = if m.abi == Abi::Elfv1 {
        let Some(libc) = m.libc(clang) else { return };
        Some(libc)
    } else {
        None
    };
    // SPARC64: the `va_arg` of clang 18 reads a `long double` at an odd
    // place from there, where its own caller puts it at the next even one
    // (`abi/long_double.c` has none at odd places there).
    let wide = !matches!(m.arch, Arch::Ppc64le | Arch::Ppc64 | Arch::Sparc64);
    let defines: &[&str] = if wide { &[] } else { &["WIDE=double"] };
    let checks = both_ways_defined(m, clang, "many_variable.c", 52, libc.as_ref(), defines);
    eprintln!(
        "{}: {checks} checks of many variable arguments, each in both directions at -O0 and -O2, against {clang}",
        m.name()
    );
}

/// The two sides of `abi/general.c`, without the registers of floats and
/// vectors, whose accesses are aligned.
#[test]
fn ryvex_c_and_clang_call_each_other_in_the_code_of_a_system_on_aarch64() {
    let Some(clang) = AARCH64_SYSTEM.tools() else { return };
    let checks = both_ways(AARCH64_SYSTEM, clang, "general.c", 36);
    eprintln!("aarch64: {checks} checks of the code of a system, against {clang}");
}

/// `_Float16`, on the targets where clang and RYVEX have it, and `__fp16` on
/// those of ARM: the calls of `abi/half.c` and the values of
/// `abi/half_values.c`: every float of 16 bits made each of the wider ones
/// and back, the middles between two of them, operations, integers,
/// constants. With the C library of the target, where there is one, those of
/// its `long double` too.
fn floats_of_16_bits(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let mut checks = both_ways(m, clang, "half.c", 528) + both_ways(m, clang, "half_values.c", 20);
    if let Some(libc) = m.libc(clang) {
        checks += both_ways_defined(m, clang, "half_values.c", 20, Some(&libc), &[]);
    }
    eprintln!("{}: {checks} checks of _Float16, each in both directions at -O0 and -O2, against {clang}", m.name());
}

/// `__int128` on the targets of 64 bits: named and variable arguments at
/// even and odd places, in registers and on the stack, and results, the
/// two sides of `abi/int128.c`.
fn wide_integers(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let checks = both_ways(m, clang, "int128.c", 120);
    eprintln!("{}: {checks} checks of __int128, each in both directions at -O0 and -O2, against {clang}", m.name());
}

/// `_BitInt` of more than 64 bits, the same calls and structures of one
/// ([`wide_integers`]), of widths whose high doubleword is full, half full
/// and holds one bit: the two sides of `abi/bitint.c`.
/// clang before 20 aligned them to 8 bytes on LoongArch64, and gave them any
/// place on SPARC64: skipped there with such a clang.
fn wide_bit_integers(m: Machine) {
    let Some(clang) = m.tools() else { return };
    if matches!(m.arch, Arch::Loongarch64 | Arch::Sparc64) && major_version(clang) < 20 {
        eprintln!("{}: _BitInt skipped, {clang} is older than 20", m.name());
        return;
    }
    let checks: usize = ["WIDTH=128", "WIDTH=100", "WIDTH=65"]
        .iter()
        .map(|width| both_ways_defined(m, clang, "bitint.c", 120, None, &[width]))
        .sum();
    eprintln!("{}: {checks} checks of _BitInt, each in both directions at -O0 and -O2, against {clang}", m.name());
}

/// The vectors of GCC (`vector_size`) of 2 to 64 bytes, of integers and
/// floats, as arguments (among integers and floats, past the registers,
/// on the stack, among variable arguments, read by the `va_arg` of each
/// side) and results, the two sides of `abi/vectors.c`: whole in a
/// register of SSE (x86-64) or a `q` register (AArch64) at 16 bytes, in
/// integer registers elsewhere, by the address of a copy where clang
/// passes them so; on the 64-bit targets also structures, unions and
/// arrays of them (the classes of x86-64 merged by eightbyte, homogeneous
/// aggregates of vectors in `d` and `q` registers on AArch64, integers
/// elsewhere), among variable arguments too.
fn vector_calls(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let checks = both_ways(m, clang, "vectors.c", 100);
    eprintln!("{}: {checks} checks of vectors, each in both directions at -O0 and -O2, against {clang}", m.name());
}

#[test]
fn ryvex_c_and_clang_pass_vectors_on_x86_64() {
    vector_calls(X86_64);
}

/// The same for a processor with AVX2, where this one has it: the
/// vectors of 32 bytes, and the structures and unions of one, in ymm
/// registers.
#[test]
fn ryvex_c_and_clang_pass_vectors_on_x86_64_with_avx2() {
    let native = ryvex_codegen::cpu::Features::native().filter(|_| Arch::host() == Some(Arch::X86_64));
    if !native.is_some_and(|f| f.has(ryvex_codegen::cpu::Features::X86_64_V3)) {
        eprintln!("skipped: needs an x86-64 host with AVX2");
        return;
    }
    vector_calls(X86_64_AVX2);
}

#[test]
fn ryvex_c_and_clang_pass_vectors_on_aarch64() {
    vector_calls(AARCH64);
}

#[test]
fn ryvex_c_and_clang_pass_vectors_on_riscv64() {
    vector_calls(RISCV64);
}

/// The others where RYVEX passes vectors as clang does: not i686 and
/// ARMv7, where clang passes them in registers of SSE and NEON, which
/// RYVEX refuses; on SPARC64, which passes a vector alone in float
/// registers (refused), the structures and unions of vectors alone.
#[test]
fn ryvex_c_and_clang_pass_vectors_on_the_other_targets() {
    for m in [LOONGARCH64, PPC64LE, PPC64, MIPS64EL, MIPS64, S390X, RISCV32, SPARC64] {
        vector_calls(m);
    }
}

/// Packed structures by value, the two sides of `abi/packed.c`: with
/// members out of their alignment (the class MEMORY of x86-64), with every
/// member in place, with bit-fields out of place, nested, of
/// `#pragma pack`; first, with one register left, with none, after the
/// float registers, as results and among variable arguments.
fn packed_structures(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let checks = both_ways(m, clang, "packed.c", 400);
    eprintln!(
        "{}: {checks} checks of packed structures, each in both directions at -O0 and -O2, against {clang}",
        m.name()
    );
}

#[test]
fn ryvex_c_and_clang_pass_packed_structures_on_x86_64() {
    packed_structures(X86_64);
}

#[test]
fn ryvex_c_and_clang_pass_packed_structures_on_aarch64() {
    packed_structures(AARCH64);
}

#[test]
fn ryvex_c_and_clang_pass_packed_structures_on_riscv64() {
    packed_structures(RISCV64);
}

/// The same on the others but SPARC64, where clang leaves the floats of a
/// structure among variable arguments in float registers.
#[test]
fn ryvex_c_and_clang_pass_packed_structures_on_the_other_targets() {
    for m in [LOONGARCH64, PPC64LE, PPC64, MIPS64EL, MIPS64, S390X, I686, RISCV32, ARMV7] {
        packed_structures(m);
    }
}

/// `long double`, the binary128 of IEEE 754 on these targets: named and
/// variable arguments at even and odd places, in registers and on the
/// stack, results, arithmetic, comparisons and conversions, the two sides
/// of `abi/long_double.c`, linked with the C library of the target and its
/// libgcc, whose functions both compilers call for the arithmetic (those of
/// the C library on SPARC64).
fn quad_long_double(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let Some(libc) = m.libc(clang) else { return };
    let checks = both_ways_with(m, clang, "long_double.c", 140, Some(&libc));
    eprintln!("{}: {checks} checks of long double, each in both directions at -O0 and -O2, against {clang}", m.name());
}

/// `abi/long_double_records.c` in both directions: `long double` and the
/// structures that hold it passed, returned and read by `va_arg`, with no
/// arithmetic on it, so no C library nor libgcc: AArch64 Linux, whose
/// homogeneous aggregates of `long double` are in vector registers, and
/// RISC-V 32, which has no C library here.
fn quad_records(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let checks = both_ways(m, clang, "long_double_records.c", 240);
    eprintln!("{}: {checks} checks of long double records, each in both directions at -O0 and -O2", m.name());
}

/// `abi/long_double_edges.c` in both directions, linked with the C library
/// and libgcc (for the conversions with `__int128`): s390x, whose processor
/// computes with the binary128 `long double` as it does with the 80 bits of
/// x87, so that both compilers give the same NaNs.
fn quad_edges(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let Some(libc) = m.libc(clang) else { return };
    let checks = both_ways_with(m, clang, "long_double_edges.c", 1500, Some(&libc));
    eprintln!("{}: {checks} checks of long double at its edges, each in both directions at -O0 and -O2", m.name());
}

/// `abi/aligned_records.c` in both directions: on AArch64 Linux, a union
/// of 16 bytes of a `long double` and a `long`, and the structures of 16
/// bytes aligned to 16 by their members (an `__int128`, a member that asks
/// for it), in an even pair of registers or at a multiple of 16 bytes of
/// the stack, as named and variable arguments and as results, and one
/// aligned by an attribute of its own alone, in the next registers.
fn aligned_records(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let checks = both_ways(m, clang, "aligned_records.c", 150);
    eprintln!("{}: {checks} checks of records aligned to 16 bytes, each in both directions at -O0 and -O2", m.name());
}

/// `abi/long_double_library.c` in both directions: the calls of the
/// functions of libgcc for `long double`, against functions of the program
/// that stand for them: for RISC-V 32, whose libgcc is not at hand here,
/// and AArch64, whose definitions receive them in vector registers.
fn quad_library_calls(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let checks = both_ways(m, clang, "long_double_library.c", 24);
    eprintln!("{}: {checks} checks of the calls of libgcc for long double, in both directions", m.name());
}

/// Programs of `long double` with the C library of the target, compiled by
/// GCC: `abi/long_double_libc.c` (printf, `va_list`, strtold and the
/// functions of `<math.h>`, every digit printed), and `libc/long_double.c`,
/// which prints what C says (its `.out`). Compiled by ryvex-c at -O0 and -O2
/// with the headers of the C library of the target, and by clang, linked
/// statically with the C and math libraries, run under qemu: the outputs
/// are the same, and that of `libc/long_double.c` is its text.
fn quad_long_double_with_libc(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let Some(libc) = m.libc(clang) else { return };
    let c_tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let programs = [(c_tests.join("abi/long_double_libc.c"), false), (c_tests.join("libc/long_double.c"), true)];
    for (path, says) in programs {
        let name = path.file_stem().unwrap().to_str().unwrap();
        let mut wanted = by_clang_with_libc(m, &libc, &path);
        if says {
            // What C says. clang (18) for MIPS64 does not give it: its
            // calls of fminl and modfl get 0.
            let text = std::fs::read_to_string(path.with_extension("out")).unwrap();
            let mips = matches!(m.arch, Arch::Mips64 | Arch::Mips64el);
            assert!(wanted == text || mips, "{} {name} by clang: {}", m.name(), difference(&wanted, &text));
            wanted = text;
        }
        for level in [Level::O0, Level::O2] {
            let got = by_ryvex_with_libc(m, &libc, &path, level);
            assert!(got == wanted, "{} {name} at {level:?}: {}", m.name(), difference(&got, &wanted));
        }
        let reference = if says { "as C says" } else { "as by clang" };
        eprintln!("{}: {name}, {} lines, by ryvex-c at -O0 and -O2 {reference}", m.name(), wanted.lines().count());
    }
}

/// `_Complex` numbers: `abi/complex.c` in both directions, which each
/// target passes and returns its own way, with the `long double` both
/// compilers have the same (`wide`), then the arithmetic, `<complex.h>` and
/// `<tgmath.h>` of `abi/complex_libc.c`, compiled by ryvex-c at -O0 and -O2,
/// as by clang, linked with the C library and libgcc of the target.
fn complex_numbers(m: Machine, wide: bool) {
    let Some(clang) = m.tools() else { return };
    let mut defines = if wide { vec![] } else { vec!["WIDE=double"] };
    // The structures RYVEX refuses: those with a binary128 `long double`,
    // and those with an `int` and a `float` in one doubleword.
    if matches!(m.arch, Arch::Riscv64 | Arch::Loongarch64 | Arch::Mips64 | Arch::Mips64el | Arch::Sparc64) {
        defines.push("NO_WIDE_RECORDS");
    }
    if m.arch == Arch::Sparc64 {
        defines.push("NO_MIXED");
    }
    // clang does not read there its own variable `_Complex float`, nor
    // `_Complex long double`: `abi/complex_variable.c` has those of ryvex-c.
    if matches!(m.arch, Arch::Sparc64 | Arch::Mips64 | Arch::Mips64el) {
        defines.push("NO_VARIABLE_FLOATS");
        complex_variables(m, clang);
    }
    if m.arch == Arch::Mips64 {
        defines.push("NO_VARIABLE_WIDE");
    }
    let checks = if m.abi == Abi::Elfv1 {
        let Some(libc) = m.libc(clang) else { return };
        both_ways_defined(m, clang, "complex.c", 1000, Some(&libc), &defines)
    } else {
        both_ways_defined(m, clang, "complex.c", 1000, None, &defines)
    };
    eprintln!("{}: {checks} checks of _Complex numbers, each in both directions at -O0 and -O2", m.name());
    // The C library of big-endian PowerPC64 is for ELFv1.
    if m.arch != Arch::Ppc64 || m.abi == Abi::Elfv1 {
        complex_library(m, clang);
    }
}

/// `abi/complex_variable.c`: the variable `_Complex` arguments of ryvex-c,
/// read by clang's `va_arg` and by its own.
fn complex_variables(m: Machine, clang: &str) {
    let path = source("complex_variable.c");
    for level in [Level::O0, Level::O2] {
        let caller = m.by_ryvex(&path, level, &["SIDE_A"]);
        let support = m.by_ryvex(&source("bare_support.c"), level, &[]);
        for reader in [m.by_clang(clang, &path, &[]), m.by_ryvex(&path, level, &[])] {
            let (got, _) = m.run("complex_variable", &[&m.system(), &support, &caller, &reader]);
            assert_eq!(got.lines().count(), 18, "{}: {got}", m.name());
            assert!(got.lines().all(|l| l.ends_with(": 1")), "{} at {level:?}: {got}", m.name());
        }
    }
}

/// The second half of [`complex_numbers`], where the C library is at hand.
fn complex_library(m: Machine, clang: &'static str) {
    let Some(libc) = m.libc(clang) else { return };
    let path = source("complex_libc.c");
    // PowerPC64: the `long double` RYVEX has. The `ld` of ELFv1 does not
    // link clang's program with it and this C library: the one for
    // little-endian prints the same.
    let ppc = matches!(m.arch, Arch::Ppc64 | Arch::Ppc64le);
    let other = if m.abi == Abi::Elfv1 { PPC64LE } else { m };
    let Some(its) = other.libc(clang) else { return };
    let wanted = by_clang_with_libc_and(other, &its, &path, if ppc { &["-mlong-double-64"] } else { &[] });
    for level in [Level::O0, Level::O2] {
        let got = by_ryvex_with_libc(m, &libc, &path, level);
        assert!(got == wanted, "{} complex_libc at {level:?}: {}", m.name(), difference(&got, &wanted));
    }
    eprintln!("{}: complex_libc, {} lines, by ryvex-c at -O0 and -O2 as by clang", m.name(), wanted.lines().count());
}

#[test]
fn ryvex_c_and_clang_pass_complex_numbers_on_x86_64() {
    complex_numbers(X86_64, true);
}

#[test]
fn ryvex_c_and_clang_pass_complex_numbers_on_i686() {
    complex_numbers(I686, true);
}

#[test]
fn ryvex_c_and_clang_pass_complex_numbers_on_aarch64() {
    complex_numbers(AARCH64, true);
}

#[test]
fn ryvex_c_and_clang_pass_complex_numbers_on_arm() {
    for m in [ARMV7, ARMV7_THUMB, ARMV4T, ARMV5TE, ARMV6, ARMV6_SOFTFP, ARMV6KZ] {
        let Some(clang) = m.tools() else { continue };
        let checks = both_ways(m, clang, "complex.c", 1000);
        eprintln!("{} {}: {checks} checks of _Complex numbers, each in both directions", m.name(), m.triple);
    }
    for m in [ARMV7_GLIBC, ARMV5TE_GLIBC] {
        let Some(clang) = m.tools() else { continue };
        complex_library(m, clang);
    }
}

#[test]
fn ryvex_c_and_clang_pass_complex_numbers_on_riscv() {
    complex_numbers(RISCV64, true);
    complex_numbers(RISCV32, true);
}

#[test]
fn ryvex_c_and_clang_pass_complex_numbers_on_loongarch64() {
    complex_numbers(LOONGARCH64, true);
}

#[test]
fn ryvex_c_and_clang_pass_complex_numbers_on_ppc64() {
    for m in [PPC64LE, PPC64, PPC64_ELFV1] {
        complex_numbers(m, false);
    }
}

#[test]
fn ryvex_c_and_clang_pass_complex_numbers_on_mips64() {
    complex_numbers(MIPS64EL, true);
    complex_numbers(MIPS64, true);
}

#[test]
fn ryvex_c_and_clang_pass_complex_numbers_on_s390x() {
    complex_numbers(S390X, true);
}

#[test]
fn ryvex_c_and_clang_pass_complex_numbers_on_sparc64() {
    complex_numbers(SPARC64, true);
}

/// The 80-bit `long double` of x87 on x86-64 and i686 Linux, against clang:
/// `abi/long_double.c` (arithmetic, comparisons, conversions, named and
/// variable arguments, results in st0), `abi/long_double_records.c` (the
/// structures that hold one, by value, as results, among variable
/// arguments), `abi/long_double_edges.c` (NaNs, infinities, denormals, the
/// bounds of every type, the values that round, through every conversion
/// and comparison), each side by each compiler at -O0 and -O2 for ryvex-c;
/// then the programs with the C library (printf, strtold, `<math.h>`).
/// Those of i686 run on an x86-64 host as its own, else under qemu-i386.
fn x87_long_double(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let Some(libc) = m.libc(clang) else { return };
    let checks = both_ways_with(m, clang, "long_double.c", 140, Some(&libc))
        + both_ways(m, clang, "long_double_records.c", 240)
        + both_ways_with(m, clang, "long_double_edges.c", 1500, Some(&libc));
    eprintln!("{}: {checks} checks of long double, each in both directions at -O0 and -O2, against {clang}", m.name());
    quad_long_double_with_libc(m);
}

/// The same against GCC (`gcc` of the host, which compiles for i686 with
/// -m32): both sides of the three files, linked by clang with the C
/// library; on x86-64 the programs with the C library too, built by GCC.
fn x87_long_double_against_gcc(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let probe = TempDir::new(&format!("gcc-{}", m.name()));
    std::fs::write(probe.0.join("c.c"), "long double f(long double x) { return x * 2; }\n").unwrap();
    let gcc = Command::new("gcc")
        .current_dir(&probe.0)
        .args(m.reference("gcc"))
        .args(["-c", "c.c", "-o", "c.o"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !gcc {
        eprintln!("no gcc for {}: skipped", m.triple);
        return;
    }
    let Some(libc) = m.libc(clang) else { return };
    let checks = both_ways_with(m, "gcc", "long_double.c", 140, Some(&libc))
        + both_ways(m, "gcc", "long_double_records.c", 240)
        + both_ways_with(m, "gcc", "long_double_edges.c", 1500, Some(&libc));
    eprintln!("{}: {checks} checks of long double, each in both directions at -O0 and -O2, against gcc", m.name());
    if m.arch != Arch::X86_64 || m.qemu().is_some() {
        return;
    }
    let c_tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    for path in [c_tests.join("abi/long_double_libc.c"), c_tests.join("libc/long_double.c")] {
        let name = path.file_stem().unwrap().to_str().unwrap();
        let dir = TempDir::new(&format!("libc-{}-{name}-gcc", m.name()));
        let program = dir.0.join("program");
        let built = Command::new("gcc")
            .args(["-std=gnu17", "-O2", "-w", "-static"])
            .arg(&path)
            .args(["-lm", "-o"])
            .arg(&program)
            .output()
            .unwrap();
        assert!(built.status.success(), "{name}: gcc: {}", String::from_utf8_lossy(&built.stderr));
        let wanted = run_program(m, &program, &format!("{name} by gcc"));
        for level in [Level::O0, Level::O2] {
            let got = by_ryvex_with_libc(m, &libc, &path, level);
            assert!(got == wanted, "{} {name} at {level:?}: {}", m.name(), difference(&got, &wanted));
        }
        eprintln!("{}: {name}, {} lines, by ryvex-c at -O0 and -O2 as by gcc", m.name(), wanted.lines().count());
    }
}

#[test]
fn ryvex_c_and_clang_pass_long_double_on_x86_64() {
    x87_long_double(X86_64);
}

#[test]
fn ryvex_c_and_clang_pass_long_double_on_i686() {
    x87_long_double(I686);
}

#[test]
fn ryvex_c_and_gcc_pass_long_double_on_x86_64() {
    x87_long_double_against_gcc(X86_64);
}

#[test]
fn ryvex_c_and_gcc_pass_long_double_on_i686() {
    x87_long_double_against_gcc(I686);
}

/// What a program prints, compiled by clang (-O1) and linked statically
/// with the C and math libraries of the target, run under qemu (or by the
/// host).
fn by_clang_with_libc(m: Machine, libc: &Libc, path: &Path) -> String {
    by_clang_with_libc_and(m, libc, path, &[])
}

/// The same, with more flags for clang.
fn by_clang_with_libc_and(m: Machine, libc: &Libc, path: &Path, extra: &[&str]) -> String {
    let name = path.file_stem().unwrap().to_str().unwrap();
    let dir = TempDir::new(&format!("libc-{}-{name}-clang", m.name()));
    let program = dir.0.join("program");
    let built = Command::new(libc.clang)
        .args(&libc.flags)
        .envs(libc.env.iter().map(|(k, v)| (k, v)))
        .args(m.flags)
        .args(["-std=gnu17", "-O1", "-w"])
        .args(extra)
        .arg(path)
        .args(&libc.math)
        .arg("-o")
        .arg(&program)
        .output()
        .unwrap();
    assert!(built.status.success(), "{} {name}: clang: {}", m.name(), String::from_utf8_lossy(&built.stderr));
    run_program(m, &program, &format!("{name} by clang"))
}

/// What a program prints, run under qemu or by the host; it must succeed.
fn run_program(m: Machine, program: &Path, what: &str) -> String {
    let out = m.command(program).output().unwrap();
    assert!(out.status.success(), "{} {what}: {:?}", m.name(), out.status);
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The same, compiled by ryvex-c with the headers of the C library of the
/// target.
fn by_ryvex_with_libc(m: Machine, libc: &Libc, path: &Path, level: Level) -> String {
    let name = path.file_stem().unwrap().to_str().unwrap();
    let dir = TempDir::new(&format!("libc-{}-{name}-{level:?}", m.name()));
    let mut options = m.options(level, &[]);
    // The headers of the cross C library; the host's own for x86-64.
    let include = cross_usr().join(m.triple).join("include");
    if include.is_dir() {
        options.system_include_dirs = Some(vec![include]);
    }
    let c = ryvex_c::compile_unit(path, &options).unwrap_or_else(|e| panic!("{name} for {}: {e}", m.name()));
    let object = dir.0.join("program.o");
    std::fs::write(&object, elf::write_object(&m.backend(&c.module)).unwrap()).unwrap();
    let program = dir.0.join("program");
    let built = Command::new(libc.clang)
        .args(&libc.flags)
        .envs(libc.env.iter().map(|(k, v)| (k, v)))
        .arg(&object)
        .args(&libc.math)
        .arg("-o")
        .arg(&program)
        .output()
        .unwrap();
    assert!(built.status.success(), "{} {name}: link: {}", m.name(), String::from_utf8_lossy(&built.stderr));
    run_program(m, &program, &format!("{name} by ryvex-c at {level:?}"))
}

/// Little-endian PowerPC64 keeps the `long double` of 64 bits: the
/// headers of its C library see that the compiler has it (no
/// `__LONG_DOUBLE_128__`, as with GCC's `-mlong-double-64`) and call the
/// functions of `double` for those of `long double` (`__nldbl_printf`...).
/// `libc/long_double.c`, by ryvex-c at -O0 and -O2 with those headers,
/// linked statically with those libraries, prints what C says.
fn double_long_double_with_libc(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let Some(libc) = m.libc(clang) else { return };
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/libc/long_double.c");
    let wanted = std::fs::read_to_string(path.with_extension("out")).unwrap();
    for level in [Level::O0, Level::O2] {
        let got = by_ryvex_with_libc(m, &libc, &path, level);
        assert!(got == wanted, "{} long_double at {level:?}: {}", m.name(), difference(&got, &wanted));
    }
    eprintln!("{}: long_double, {} lines, by ryvex-c at -O0 and -O2 as C says", m.name(), wanted.lines().count());
}

#[test]
fn the_c_library_of_ppc64le_takes_the_long_double_of_64_bits() {
    double_long_double_with_libc(PPC64LE);
}

#[test]
fn the_c_library_of_ppc64_elfv1_takes_the_long_double_of_64_bits() {
    double_long_double_with_libc(PPC64_ELFV1);
}

#[test]
fn ryvex_c_and_clang_pass_long_double_on_aarch64() {
    quad_records(AARCH64);
    aligned_records(AARCH64);
    quad_library_calls(AARCH64);
    quad_long_double(AARCH64);
    quad_long_double_with_libc(AARCH64);
}

#[test]
fn ryvex_c_and_clang_pass_long_double_on_s390x() {
    quad_records(S390X);
    quad_long_double(S390X);
    quad_edges(S390X);
    quad_long_double_with_libc(S390X);
}

#[test]
fn ryvex_c_and_clang_pass_long_double_on_riscv32() {
    quad_records(RISCV32);
    quad_library_calls(RISCV32);
}

#[test]
fn ryvex_c_and_clang_pass_long_double_on_riscv64() {
    quad_long_double(RISCV64);
    quad_long_double_with_libc(RISCV64);
}

#[test]
fn ryvex_c_and_clang_pass_long_double_on_loongarch64() {
    quad_long_double(LOONGARCH64);
    quad_long_double_with_libc(LOONGARCH64);
}

#[test]
fn ryvex_c_and_clang_pass_long_double_on_mips64el() {
    quad_long_double(MIPS64EL);
    quad_long_double_with_libc(MIPS64EL);
}

#[test]
fn ryvex_c_and_clang_pass_long_double_on_mips64() {
    quad_long_double(MIPS64);
    quad_long_double_with_libc(MIPS64);
}

#[test]
fn ryvex_c_and_clang_pass_long_double_on_sparc64() {
    quad_long_double(SPARC64);
    quad_long_double_with_libc(SPARC64);
}

#[test]
fn ryvex_c_and_clang_pass_int128_on_x86_64() {
    wide_integers(X86_64);
}

#[test]
fn ryvex_c_and_clang_pass_int128_on_aarch64() {
    wide_integers(AARCH64);
}

#[test]
fn ryvex_c_and_clang_pass_int128_on_riscv64() {
    wide_integers(RISCV64);
}

#[test]
fn ryvex_c_and_clang_pass_int128_on_loongarch64() {
    wide_integers(LOONGARCH64);
}

#[test]
fn ryvex_c_and_clang_pass_int128_on_ppc64le() {
    wide_integers(PPC64LE);
}

#[test]
fn ryvex_c_and_clang_pass_int128_on_ppc64() {
    wide_integers(PPC64);
}

#[test]
fn ryvex_c_and_clang_pass_int128_on_mips64el() {
    wide_integers(MIPS64EL);
}

#[test]
fn ryvex_c_and_clang_pass_int128_on_mips64() {
    wide_integers(MIPS64);
}

#[test]
fn ryvex_c_and_clang_pass_int128_on_s390x() {
    wide_integers(S390X);
}

#[test]
fn ryvex_c_and_clang_pass_int128_on_sparc64() {
    wide_integers(SPARC64);
}

/// `abi/padded_records.c` in both directions, on x86-64: structures of 16
/// bytes of one member, which fills them or is followed by padding.
#[test]
fn ryvex_c_and_clang_pass_padded_structures_on_x86_64() {
    let Some(clang) = X86_64.tools() else { return };
    let checks = both_ways(X86_64, clang, "padded_records.c", 60);
    eprintln!("x86_64: {checks} checks of padded structures, each in both directions at -O0 and -O2");
}

#[test]
fn ryvex_c_and_clang_pass_bit_integers_on_x86_64() {
    wide_bit_integers(X86_64);
}

#[test]
fn ryvex_c_and_clang_pass_bit_integers_on_aarch64() {
    wide_bit_integers(AARCH64);
}

#[test]
fn ryvex_c_and_clang_pass_bit_integers_on_riscv64() {
    wide_bit_integers(RISCV64);
}

#[test]
fn ryvex_c_and_clang_pass_bit_integers_on_loongarch64() {
    wide_bit_integers(LOONGARCH64);
}

#[test]
fn ryvex_c_and_clang_pass_bit_integers_on_ppc64() {
    wide_bit_integers(PPC64LE);
    wide_bit_integers(PPC64);
}

#[test]
fn ryvex_c_and_clang_pass_bit_integers_on_mips64() {
    wide_bit_integers(MIPS64EL);
    wide_bit_integers(MIPS64);
}

#[test]
fn ryvex_c_and_clang_pass_bit_integers_on_s390x() {
    wide_bit_integers(S390X);
}

#[test]
fn ryvex_c_and_clang_pass_bit_integers_on_sparc64() {
    wide_bit_integers(SPARC64);
}

#[test]
fn ryvex_c_and_clang_pass_variable_structures_on_x86_64() {
    variable_structures(X86_64);
}

#[test]
fn ryvex_c_and_clang_pass_variable_structures_on_aarch64() {
    variable_structures(AARCH64);
}

#[test]
fn ryvex_c_and_clang_pass_variable_structures_on_i686() {
    variable_structures(I686);
}

#[test]
fn ryvex_c_and_clang_pass_variable_structures_on_riscv32() {
    variable_structures(RISCV32);
}

#[test]
fn ryvex_c_and_clang_pass_variable_structures_on_armv7() {
    variable_structures(ARMV7);
}

#[test]
fn ryvex_c_and_clang_pass_many_variable_arguments_on_x86_64() {
    many_variable_arguments(X86_64);
}

#[test]
fn ryvex_c_and_clang_pass_many_variable_arguments_on_i686() {
    many_variable_arguments(I686);
}

#[test]
fn ryvex_c_and_clang_pass_many_variable_arguments_on_aarch64() {
    many_variable_arguments(AARCH64);
}

#[test]
fn ryvex_c_and_clang_pass_many_variable_arguments_on_riscv64() {
    many_variable_arguments(RISCV64);
}

#[test]
fn ryvex_c_and_clang_pass_many_variable_arguments_on_riscv32() {
    many_variable_arguments(RISCV32);
}

#[test]
fn ryvex_c_and_clang_pass_many_variable_arguments_on_loongarch64() {
    many_variable_arguments(LOONGARCH64);
}

#[test]
fn ryvex_c_and_clang_pass_many_variable_arguments_on_ppc64le() {
    many_variable_arguments(PPC64LE);
}

#[test]
fn ryvex_c_and_clang_pass_many_variable_arguments_on_ppc64() {
    many_variable_arguments(PPC64);
}

#[test]
fn ryvex_c_and_clang_pass_many_variable_arguments_on_ppc64_elfv1() {
    many_variable_arguments(PPC64_ELFV1);
}

#[test]
fn ryvex_c_and_clang_pass_many_variable_arguments_on_mips64el() {
    many_variable_arguments(MIPS64EL);
}

#[test]
fn ryvex_c_and_clang_pass_many_variable_arguments_on_mips64() {
    many_variable_arguments(MIPS64);
}

#[test]
fn ryvex_c_and_clang_pass_many_variable_arguments_on_s390x() {
    many_variable_arguments(S390X);
}

#[test]
fn ryvex_c_and_clang_pass_many_variable_arguments_on_sparc64() {
    many_variable_arguments(SPARC64);
}

#[test]
fn ryvex_c_and_clang_pass_many_variable_arguments_on_armv7() {
    many_variable_arguments(ARMV7);
}

#[test]
fn ryvex_c_and_clang_call_each_other_on_x86_64() {
    calling_convention(X86_64);
}

#[test]
fn ryvex_c_and_clang_call_each_other_on_aarch64() {
    calling_convention(AARCH64);
}

#[test]
fn ryvex_c_and_clang_call_each_other_on_riscv64() {
    calling_convention(RISCV64);
}

#[test]
fn ryvex_c_and_clang_call_each_other_on_loongarch64() {
    calling_convention(LOONGARCH64);
}

#[test]
fn ryvex_c_and_clang_call_each_other_on_ppc64le() {
    calling_convention(PPC64LE);
}

#[test]
fn ryvex_c_and_clang_call_each_other_on_mips64el() {
    calling_convention(MIPS64EL);
}

#[test]
fn ryvex_c_and_clang_call_each_other_on_mips64() {
    calling_convention(MIPS64);
}

#[test]
fn ryvex_c_and_clang_call_each_other_on_s390x() {
    calling_convention(S390X);
}

#[test]
fn ryvex_c_and_clang_call_each_other_on_ppc64() {
    calling_convention(PPC64);
}

/// ELFv1, glibc's: linked by GNU ld with the C library.
#[test]
fn ryvex_c_and_clang_call_each_other_on_ppc64_elfv1() {
    calling_convention_with_libc(PPC64_ELFV1);
}

#[test]
fn ryvex_c_and_clang_call_each_other_on_sparc64() {
    calling_convention(SPARC64);
}

#[test]
fn floats_of_16_bits_are_those_of_clang_on_x86() {
    floats_of_16_bits(X86_64);
    floats_of_16_bits(X86_64_AVX2);
    floats_of_16_bits(I686);
}

#[test]
fn floats_of_16_bits_are_those_of_clang_on_arm() {
    floats_of_16_bits(AARCH64);
    for m in [ARMV7, ARMV7_THUMB, ARMV5TE, ARMV6_SOFTFP] {
        floats_of_16_bits(m);
    }
}

#[test]
fn floats_of_16_bits_are_those_of_clang_on_riscv_and_loongarch64() {
    floats_of_16_bits(RISCV64);
    floats_of_16_bits(RISCV32);
    floats_of_16_bits(LOONGARCH64);
}

#[test]
fn ryvex_c_and_clang_call_each_other_on_i686() {
    calling_convention(I686);
}

#[test]
fn ryvex_c_and_clang_call_each_other_on_riscv32() {
    calling_convention(RISCV32);
}

#[test]
fn ryvex_c_and_clang_call_each_other_on_armv7() {
    calling_convention(ARMV7);
}

/// The same in Thumb-2 ([`ryvex_codegen::thumb`]): ryvex-c in Thumb-2
/// against clang's `-mthumb`, and each in one set against the other in the
/// other, where every call between the two compilers changes the set.
#[test]
fn ryvex_c_and_clang_call_each_other_on_armv7_in_thumb() {
    use ryvex_codegen::thumb;
    for (m, ryvex_thumb) in [(ARMV7_THUMB, true), (ARMV7, true), (ARMV7_THUMB, false)] {
        thumb::with(ryvex_thumb, || calling_convention(m));
        eprintln!("  (ryvex-c in {}, clang in {})", if ryvex_thumb { "Thumb-2" } else { "A32" }, m.flags[3]);
    }
}

/// The calling convention between ryvex-c and clang on the older versions
/// of 32-bit ARM, the two in the same convention of floats: in the core
/// registers (ARMv4T and ARMv5TE without VFP, whose floats the functions of
/// the run-time ABI compute, and ARMv6 with VFPv2), or in the VFP registers
/// (ARMv6 and ARMv6KZ, `gnueabihf`).
#[test]
fn ryvex_c_and_clang_call_each_other_on_the_older_arm() {
    for m in [ARMV4T, ARMV5TE, ARMV6_SOFTFP, ARMV6, ARMV6KZ] {
        calling_convention(m);
    }
}

/// The same with many variable arguments, of mixed types, most on the
/// stack.
#[test]
fn ryvex_c_and_clang_pass_many_variable_arguments_on_the_older_arm() {
    for m in [ARMV4T, ARMV5TE, ARMV6_SOFTFP, ARMV6, ARMV6KZ] {
        many_variable_arguments(m);
    }
}

/// With the C library of Debian's armel (ARMv5TE, soft float): the frames
/// of `abi/vla_unwind.c` walked by its unwinder, and the `long double` of 64
/// bits given to its `printf` (`libc/long_double.c`), as on ARMv7; the code
/// of ryvex-c for ARMv5TE, and for ARMv4T (`pop` into lr and `bx lr`).
#[test]
fn the_c_library_of_armel_runs_the_programs_of_armv5te_and_armv4t() {
    for m in [ARMV5TE_GLIBC, ARMV4T_GLIBC] {
        ryvex_codegen::arm::with(m.profile(), || {
            vla_unwinding(m);
            double_long_double_with_libc(m);
        });
    }
}

/// `abi/vla_unwind.c`: frames that take memory from the stack when the
/// program runs (arrays of variable length, `alloca`, alignments above that
/// of the stack), walked by the unwinder of libgcc (`_Unwind_Backtrace`,
/// from the unwinding tables of each target, `.ARM.exidx` on ARMv7) and
/// read by the C library. The program by ryvex-c at -O0 and -O2, linked
/// statically with the C library of the target, prints what the program of
/// clang prints, one more frame for each level.
fn vla_unwinding(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let Some(libc) = m.libc(clang) else { return };
    let path = source("vla_unwind.c");
    // Unwinding tables for the C of clang, which some targets have only
    // with it.
    let wanted = by_clang_with_libc_and(m, &libc, &path, &["-funwind-tables"]);
    for depth in [1, 14, 27, 40] {
        assert!(wanted.contains(&format!("depth {depth}: {depth} frames more")), "{}: {wanted}", m.name());
    }
    for level in [Level::O0, Level::O2] {
        let got = by_ryvex_with_libc(m, &libc, &path, level);
        assert!(got == wanted, "{} vla_unwind at {level:?}: {}", m.name(), difference(&got, &wanted));
    }
    eprintln!("{}: vla_unwind by ryvex-c at -O0 and -O2 as by {clang}", m.name());
}

#[test]
fn the_unwinder_walks_frames_that_take_stack_on_x86_64_and_i686() {
    vla_unwinding(X86_64);
    vla_unwinding(I686);
}

/// `-mstackrealign` on i686 ([`ryvex_codegen::realign`]): `abi/stack_realign.c`,
/// whose caller by clang calls a function of ryvex-c with the stack aligned
/// to 4 bytes only, which calls a function of clang that keeps a vector in
/// its frame with `movaps`. Realigned, at -O0 and -O2, the vector is
/// aligned at every call and the program prints what it should; without
/// the realignment it is not, and the program stops at the second call.
/// Then `abi/vla_unwind.c` realigned, whose frames the unwinder of libgcc
/// walks from ebp, prints what clang's program with `-mstackrealign` prints.
#[test]
fn a_stack_aligned_to_4_is_realigned_on_i686() {
    let m = I686;
    let Some(clang) = m.tools() else { return };
    let Some(libc) = m.libc(clang) else { return };
    let path = source("stack_realign.c");
    let caller = m.by_clang(clang, &path, &["SIDE_A"]);
    let mut wanted = String::new();
    let mut sum = 0;
    for shift in [0, 4, 8, 12] {
        let x = 10 + shift;
        wanted += &format!("sse_user({x}): vector at 0 modulo 16\n");
        let r = 2 * x + (x..=x + x % 7).sum::<i32>() + shift;
        wanted += &format!("shift {shift}: {r}\n");
        sum += r;
    }
    wanted += &format!("sum {sum}\n");
    let first = wanted.lines().take(2).map(|l| format!("{l}\n")).collect::<String>();
    for level in [Level::O0, Level::O2] {
        let realigned = realign::with(true, || m.by_ryvex(&path, level, &[]));
        let (got, status) = m.run_with_libc("stack_realign", &[&caller, &realigned], &libc);
        assert!(
            status == Some(0) && got == wanted,
            "realigned at {level:?}: {status:?}, {}",
            difference(&got, &wanted)
        );
        let plain = m.by_ryvex(&path, level, &[]);
        let (got, status) = m.run_with_libc("stack_not_realigned", &[&caller, &plain], &libc);
        assert!(status != Some(0) && got == first, "not realigned at {level:?}: {status:?}, {got}");
    }
    eprintln!("i686: a stack aligned to 4 realigned by ryvex-c at -O0 and -O2 for movaps of clang, a fault without");
    let path = source("vla_unwind.c");
    let wanted = by_clang_with_libc_and(m, &libc, &path, &["-funwind-tables", "-mstackrealign"]);
    for level in [Level::O0, Level::O2] {
        let got = realign::with(true, || by_ryvex_with_libc(m, &libc, &path, level));
        assert!(got == wanted, "vla_unwind realigned at {level:?}: {}", difference(&got, &wanted));
    }
    eprintln!("i686: vla_unwind realigned by ryvex-c at -O0 and -O2 as by {clang} -mstackrealign");
}

#[test]
fn the_unwinder_walks_frames_that_take_stack_on_aarch64_and_riscv64() {
    vla_unwinding(AARCH64);
    vla_unwinding(RISCV64);
}

#[test]
fn the_unwinder_walks_frames_that_take_stack_on_loongarch64_and_armv7() {
    vla_unwinding(LOONGARCH64);
    vla_unwinding(ARMV7_GLIBC);
}

/// The same with the functions of ryvex-c in Thumb-2: the unwinder of
/// libgcc (in A32 in Debian's armhf) walks their frames from the indices of
/// `.ARM.exidx`, as it walks those of clang's `-mthumb`.
#[test]
fn the_unwinder_walks_thumb_frames_on_armv7() {
    ryvex_codegen::thumb::with(true, || vla_unwinding(ARMV7_GLIBC_THUMB));
}

#[test]
fn the_unwinder_walks_frames_that_take_stack_on_ppc64() {
    vla_unwinding(PPC64LE);
    vla_unwinding(PPC64_ELFV1);
}

#[test]
fn the_unwinder_walks_frames_that_take_stack_on_mips64() {
    vla_unwinding(MIPS64);
    vla_unwinding(MIPS64EL);
}

#[test]
fn the_unwinder_walks_frames_that_take_stack_on_s390x_and_sparc64() {
    vla_unwinding(S390X);
    vla_unwinding(SPARC64);
}

/// What `windows/c/constructors.c` prints on Linux: the C library calls
/// the addresses of `.init_array` before `main` in the order the linker
/// sorted them, by priority, the lowest first, the default last; those of
/// `.fini_array` in the other order, after the functions given to
/// `atexit`: the destructors of the default priority first, those of the
/// second object before those of the first, the lowest priority last.
const STRUCTORS: &str = "\
second: constructor 101
first: constructor 150
second: constructor 200
first: constructor 400
first: constructor
second: constructor
second: constructor 65535
main: 1111 steps
atexit: given by a constructor
second: destructor
first: destructor, -1 steps
first: destructor 300
second: destructor 200
";

/// Constructors and destructors of several priorities,
/// `windows/c/constructors.c`: its two halves, each compiled by ryvex-c (at
/// -O0 and -O2) or by clang (-O2), in every combination, and the whole by
/// ryvex-c, linked with the C library of the target by `ld.lld`
/// (statically), and on an x86-64 host by its `cc` too (GNU ld, with the
/// shared C library). Every program prints what clang's prints, and that is
/// [`STRUCTORS`]: ryvex-c names the sections of each priority as clang does
/// (`.init_array.101`), which the linkers sort.
fn constructors_and_destructors(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let Some(libc) = m.libc(clang) else { return };
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/windows/c/constructors.c");
    let include = cross_usr().join(m.triple).join("include");
    let by_ryvex = |level: Level, defines: &[&str]| -> Vec<u8> {
        let mut options = m.options(level, defines);
        if include.is_dir() {
            options.system_include_dirs = Some(vec![include.clone()]);
        }
        let c = ryvex_c::compile_unit(&source, &options).unwrap_or_else(|e| panic!("{}: {e}", m.name()));
        elf::write_object(&m.backend(&c.module)).unwrap()
    };
    let by_clang = |defines: &[&str]| -> Vec<u8> {
        let dir = TempDir::new(&format!("structors-{}-clang", m.name()));
        let o = dir.0.join("c.o");
        // The target and the headers of its C library.
        let target =
            libc.flags.iter().filter(|f| ["--target", "--sysroot", "--gcc-toolchain"].iter().any(|p| f.starts_with(p)));
        let out = Command::new(libc.clang)
            .args(target)
            .args(m.flags)
            .args(["-O2", "-w", "-c"])
            .args(defines.iter().map(|d| format!("-D{d}")))
            .arg(&source)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert!(out.status.success(), "{clang} for {}: {}", m.name(), String::from_utf8_lossy(&out.stderr));
        std::fs::read(&o).unwrap()
    };
    // The host's `cc`, for the programs of the host.
    let gnu_ld = m.arch == Arch::X86_64 && m.qemu().is_none() && have("cc");
    let run = |name: &str, objects: &[&[u8]]| -> Vec<(&str, (String, Option<i32>))> {
        let mut runs = vec![("ld.lld", m.run_with_libc(&format!("structors-{name}"), objects, &libc))];
        if gnu_ld {
            let dir = TempDir::new(&format!("structors-{name}-cc"));
            let mut cc = Command::new("cc");
            cc.current_dir(&dir.0).arg("-no-pie");
            for (i, o) in objects.iter().enumerate() {
                std::fs::write(dir.0.join(format!("{i}.o")), o).unwrap();
                cc.arg(format!("{i}.o"));
            }
            let out = cc.args(["-o", "program"]).output().unwrap();
            assert!(out.status.success(), "{name}: cc: {}", String::from_utf8_lossy(&out.stderr));
            let out = Command::new(dir.0.join("program")).output().unwrap();
            runs.push(("cc", (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code())));
        }
        runs
    };
    let halves = [&["FIRST"][..], &["SECOND"]];
    let by_clang = halves.map(by_clang);
    for (linker, got) in run("cc", &[&by_clang[0], &by_clang[1]]) {
        assert!(
            got == (STRUCTORS.to_string(), Some(0)),
            "{} by clang, {linker}: {}",
            m.name(),
            difference(&got.0, STRUCTORS)
        );
    }
    let mut programs = 0;
    for level in [Level::O0, Level::O2] {
        let whole = by_ryvex(level, &[]);
        let by_ryvex = halves.map(|defines| by_ryvex(level, defines));
        for (a, b) in [(true, false), (false, true), (true, true)] {
            let pick = |ryvex: bool, half: usize| if ryvex { &by_ryvex[half] } else { &by_clang[half] };
            let who = |ryvex: bool| if ryvex { "ryvex-c" } else { clang };
            let name = format!("{level:?}-{}{}", if a { 'r' } else { 'c' }, if b { 'r' } else { 'c' });
            for (linker, got) in run(&name, &[pick(a, 0), pick(b, 1)]) {
                assert!(
                    got == (STRUCTORS.to_string(), Some(0)),
                    "{} at {level:?}, the first half by {}, the second by {}, {linker}: {:?} {}",
                    m.name(),
                    who(a),
                    who(b),
                    got.1,
                    difference(&got.0, STRUCTORS)
                );
                programs += 1;
            }
        }
        for (linker, got) in run(&format!("{level:?}-whole"), &[&whole]) {
            assert!(
                got == (STRUCTORS.to_string(), Some(0)),
                "{} whole at {level:?}, {linker}: {}",
                m.name(),
                difference(&got.0, STRUCTORS)
            );
            programs += 1;
        }
    }
    eprintln!("{}: constructors and destructors, {programs} programs as clang's", m.name());
}

#[test]
fn constructors_and_destructors_run_as_clang_s_on_x86_64() {
    constructors_and_destructors(X86_64);
}

#[test]
fn constructors_and_destructors_run_as_clang_s_on_aarch64_and_riscv64() {
    constructors_and_destructors(AARCH64);
    constructors_and_destructors(RISCV64);
}

/// What `linux/constructors.c` prints: the constructors by priority, the
/// lowest first, the default last, before `main`; the destructors in the
/// other order after it, whether `main` returns or ends the program.
const STATIC_STRUCTORS: &str = "\
second: constructor 101
first: constructor 150
second: constructor 200
first: constructor 400
first: constructor
second: constructor
second: constructor 65535
main: 1111 steps
second: destructor
first: destructor, -1 steps
first: destructor 300
second: destructor 200
";

impl Machine {
    /// [`Machine::system`], whose entry runs the constructors and
    /// destructors of the program through the startup code of RYVEX
    /// ([`ryvex_codegen::runtime::startup`]), from the arrays `ld.lld`
    /// puts between the symbols it defines; its `exit` runs the
    /// destructors first.
    fn system_with_startup(self) -> Vec<u8> {
        use ryvex_codegen::runtime;
        let pointer = if self.ilp32() { 4 } else { 8 };
        let write = if self.ilp32() {
            "export fn @write(i32, ptr, i32) -> i32 {\nb0:\n  v0:i32 = param 0\n  v1:ptr = param 1\n  \
             v2:i32 = param 2\n  v3:i64 = zext v2\n  v4:i64 = sys write(v0, v1, v3)\n  v5:i32 = trunc v4\n  \
             ret v5\n}\n"
        } else {
            "export fn @write(i32, ptr, i64) -> i64 {\nb0:\n  v0:i32 = param 0\n  v1:ptr = param 1\n  \
             v2:i64 = param 2\n  v3:i64 = sys write(v0, v1, v2)\n  ret v3\n}\n"
        };
        let mut system = parse::module(&format!(
            "{write}\nexport fn @exit(i32) {{\nb0:\n  v0:i32 = param 0\n  call @{}()\n  sys exit(v0)\n  trap\n}}\n",
            runtime::RUN_FINI
        ))
        .unwrap();
        let startup = runtime::startup(&[ryvex_ir::Type::I32, ryvex_ir::Type::Ptr], Some(ryvex_ir::Type::I32), pointer);
        system.functions.extend(startup.functions);
        system.data.extend(startup.data);
        if self.arch == Arch::Armv7 {
            system.functions.extend(ryvex_armv7::aeabi().functions);
        } else if self.ilp32() {
            system.functions.extend(parse::module(&int64_support()).unwrap().functions);
        }
        let rt = if self.ilp32() { ryvex_codegen::runtime::module_32() } else { ryvex_codegen::runtime::module() };
        for f in rt.functions {
            if !system.defines(&f.name) {
                system.functions.push(f);
            }
        }
        let mut obj = self.backend(&system);
        for f in &mut obj.functions {
            if f.name == "write" || f.name == "exit" {
                f.linkage = Linkage::Export;
            }
        }
        obj.functions.insert(0, runtime::start_calling(self.start(), runtime::START_MAIN));
        elf::write_object(&obj).unwrap()
    }

    /// A module made a static executable by RYVEX alone.
    fn executable(self, m: &ryvex_ir::Module) -> Vec<u8> {
        match self.arch {
            Arch::X86_64 => ryvex_x64::compile_executable(m),
            Arch::Aarch64 => ryvex_a64::compile_executable(m),
            Arch::Riscv64 => ryvex_rv64::compile_executable(m),
            Arch::Loongarch64 => ryvex_la64::compile_executable(m),
            Arch::Ppc64le => ryvex_ppc64::compile_executable(m),
            Arch::Mips64el => ryvex_mips64::compile_executable_in(ByteOrder::Little, m),
            Arch::Mips64 => ryvex_mips64::compile_executable_in(ByteOrder::Big, m),
            Arch::Ppc64 => ryvex_ppc64::compile_executable_in(ByteOrder::Big, m),
            Arch::Sparc64 => ryvex_sparc64::compile_executable(m),
            Arch::I686 => ryvex_x86::compile_executable(m),
            Arch::Riscv32 => ryvex_rv32::compile_executable(m),
            Arch::Armv7 => ryvex_armv7::compile_executable(m),
            _ => ryvex_s390x::compile_executable(m),
        }
        .unwrap_or_else(|e| panic!("{}: executable: {e}", self.name()))
    }

    /// Modules compiled apart, linked by RYVEX into a static executable:
    /// the entry and the startup code with the one that defines `main`.
    fn executable_of(self, modules: Vec<ryvex_ir::Module>) -> Vec<u8> {
        use ryvex_codegen::runtime;
        let mut objects = vec![];
        let mut entry = None;
        for mut m in modules {
            if self.ilp32() {
                runtime::link_into_32(&mut m).unwrap();
            } else {
                runtime::link_into(&mut m).unwrap();
            }
            let mut start = None;
            if m.function("main").is_some() {
                let callee = runtime::add_startup(&mut m, if self.ilp32() { 4 } else { 8 }).unwrap();
                start = Some(runtime::start_calling(self.start(), callee));
            }
            let mut obj = self.backend(&m);
            if let Some(start) = start {
                entry = Some(start.name.clone());
                obj.functions.insert(0, start);
            }
            objects.push(obj);
        }
        elf::link_executable(&objects, &entry.expect("a module with main"))
            .unwrap_or_else(|e| panic!("{}: link: {e}", self.name()))
    }

    /// Runs a static executable, under qemu where the host does not run it
    /// itself: what it printed and its status.
    fn run_executable(self, name: &str, bytes: &[u8]) -> (String, Option<i32>) {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new(&format!("{}-{name}", self.name()));
        let program = dir.0.join("program");
        std::fs::write(&program, bytes).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A test that forks while this one still holds the file open for
        // writing keeps it open in its child until that child runs its
        // own program: the kernel refuses to run this one for a moment
        // (ETXTBSY).
        let mut tries = 0;
        let out = loop {
            match self.command(&program).output() {
                Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                result => break result.unwrap(),
            }
        };
        (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code())
    }
}

/// Constructors and destructors of several priorities in the static
/// executables RYVEX links alone: `linux/constructors.c`, whose `main`
/// returns or calls `exit`, compiled by ryvex-c at -O0 and -O2, whole
/// ([`Machine::executable`], the startup code its entry calls) and in two
/// halves linked together ([`Machine::executable_of`]), prints
/// [`STATIC_STRUCTORS`], as clang's program does: linked with the C
/// library of the target where it is installed (by `ld.lld`, and by `cc`
/// on an x86-64 host), whose startup code runs the arrays GNU ld and
/// `ld.lld` sort; elsewhere with [`Machine::system_with_startup`].
fn constructors_of_static_executables(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linux/constructors.c");
    // The C library of big-endian PowerPC64 is of ELFv1.
    let libc = if m.arch == Arch::Ppc64 { None } else { m.libc(clang) };
    let gnu_ld = m.arch == Arch::X86_64 && m.qemu().is_none() && have("cc");
    let compile = |level: Level, defines: &[&str]| -> ryvex_ir::Module {
        ryvex_c::compile_unit(&source, &m.options(level, defines))
            .unwrap_or_else(|e| panic!("{}: {e}", m.name()))
            .module
    };
    let mut programs = 0;
    for exit in [false, true] {
        let want = (STATIC_STRUCTORS.to_string(), Some(if exit { 3 } else { 0 }));
        let with = |more: &'static str| -> Vec<&'static str> { if exit { vec!["EXIT", more] } else { vec![more] } };
        let defines: Vec<&str> = if exit { vec!["EXIT"] } else { vec![] };
        let tag = if exit { "exit" } else { "return" };
        // clang's program.
        let object = m.by_clang(clang, &source, &defines);
        let mut runs = vec![];
        match &libc {
            Some(libc) => {
                runs.push(("ld.lld, with the C library", m.run_with_libc(&format!("cs-{tag}"), &[&object], libc)))
            }
            None => runs.push(("ld.lld", m.run(&format!("cs-{tag}"), &[&m.system_with_startup(), &object]))),
        }
        if gnu_ld {
            let dir = TempDir::new(&format!("cs-{tag}-cc"));
            std::fs::write(dir.0.join("c.o"), &object).unwrap();
            let out =
                Command::new("cc").current_dir(&dir.0).args(["-no-pie", "c.o", "-o", "program"]).output().unwrap();
            assert!(out.status.success(), "cc: {}", String::from_utf8_lossy(&out.stderr));
            let out = Command::new(dir.0.join("program")).output().unwrap();
            runs.push(("cc", (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code())));
        }
        for (linker, got) in runs {
            assert!(
                got == want,
                "{} {tag}, by {clang}, {linker}: {:?} {}",
                m.name(),
                got.1,
                difference(&got.0, &want.0)
            );
        }
        for level in [Level::O0, Level::O2] {
            let whole = m.executable(&compile(level, &defines));
            let halves = m.executable_of(vec![compile(level, &with("FIRST")), compile(level, &with("SECOND"))]);
            for (what, exe) in [("whole", whole), ("halves", halves)] {
                let got = m.run_executable(&format!("cs-{tag}-{level:?}-{what}"), &exe);
                assert!(
                    got == want,
                    "{} {tag} at {level:?}, {what}, linked by RYVEX: {:?} {}",
                    m.name(),
                    got.1,
                    difference(&got.0, &want.0)
                );
                programs += 1;
            }
        }
    }
    eprintln!("{}: constructors of static executables, {programs} programs of RYVEX as clang's", m.name());
}

/// The switches of `c/switches.c` (dense or with holes, of 32 and 64 bits,
/// from any value on, in loops, of 512 cases, in functions longer than what a
/// branch reaches), in the code of each model: an executable, one of position
/// and a shared library.
fn switches_through_tables(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let libc = if m.abi == Abi::Elfv1 {
        let Some(libc) = m.libc(clang) else { return };
        Some(libc)
    } else {
        None
    };
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/c/switches.c");
    let run = |name: &str, object: &[u8]| match &libc {
        Some(libc) => m.run_with_libc(name, &[object], libc),
        None => m.run(name, &[&m.system(), object]),
    };
    let want = run("switches-cc", &m.by_clang(clang, &source, &[]));
    assert!(want.0.lines().count() > 10 && want.1 == Some(0), "{}: {want:?}", m.name());
    for level in [Level::O0, Level::O1, Level::O2] {
        for model in [Model::Static, Model::Pie, Model::Pic] {
            // On i686, the stack realigned too: a function that also moves
            // it has one register less for the values in memory.
            for realigned in [false, true] {
                if realigned && m.arch != Arch::I686 {
                    continue;
                }
                let object = pic::with(Position::new(model, []), || {
                    realign::with(realigned, || {
                        thumb::with(m.flags.contains(&"-mthumb"), || m.by_ryvex(&source, level, &[]))
                    })
                });
                let got = run(&format!("switches-{level:?}-{model:?}-{realigned}"), &object);
                let how = if realigned { ", the stack realigned" } else { "" };
                let name = m.name();
                assert!(
                    got == want,
                    "{name} at {level:?}, {model:?}{how}: {:?} {}",
                    got.1,
                    difference(&got.0, &want.0)
                );
            }
        }
    }
}

#[test]
fn switches_through_tables_on_64_bits() {
    for m in [X86_64, AARCH64, RISCV64, LOONGARCH64, PPC64LE, PPC64, MIPS64EL, MIPS64, S390X, SPARC64] {
        switches_through_tables(m);
    }
}

#[test]
fn switches_through_tables_on_32_bits() {
    for m in [I686, RISCV32, ARMV7, ARMV7_THUMB, ARMV6] {
        switches_through_tables(m);
    }
}

#[test]
fn switches_through_tables_in_elfv1() {
    switches_through_tables(PPC64_ELFV1);
}

/// The calls that end a function, as jumps (`linux/deep_calls.c`, which has
/// not the stack for calls).
#[test]
fn last_calls_take_no_stack() {
    for m in [X86_64, AARCH64, RISCV64, RISCV32, LOONGARCH64, S390X] {
        let Some(clang) = m.tools() else { continue };
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linux/deep_calls.c");
        let run = |name: &str, object: &[u8]| m.run(name, &[&m.system(), object]);
        let want = run("deep-cc", &m.by_clang(clang, &source, &[]));
        assert_eq!((want.0.lines().count(), want.1), (2, Some(0)), "{}", m.name());
        for model in [Model::Static, Model::Pie, Model::Pic] {
            let object = pic::with(Position::new(model, []), || m.by_ryvex(&source, Level::O2, &[]));
            assert_eq!(run(&format!("deep-{model:?}"), &object), want, "{} {model:?}", m.name());
        }
    }
}

/// The divisions by 0 of the processors that go on (`linux/divisions.c`),
/// as clang leaves them; the code stops there where it tests them.
#[test]
fn divisions_by_zero_go_on() {
    use ryvex_codegen::cpu::{self, Features};
    for m in [AARCH64, RISCV64, RISCV32] {
        let Some(clang) = m.tools() else { continue };
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linux/divisions.c");
        let run = |name: &str, object: &[u8]| m.run(name, &[&m.system(), object]);
        let want = run("divisions-cc", &m.by_clang(clang, &source, &[]));
        assert_eq!((want.0.lines().count(), want.1), (7, Some(0)), "{}", m.name());
        for level in [Level::O0, Level::O2] {
            let free = Features::BASELINE.with_free_divisions();
            let object = cpu::with(free, || m.by_ryvex(&source, level, &[]));
            assert_eq!(run("divisions", &object), want, "{} {level:?}", m.name());
            let (out, status) = run("divisions-tested", &m.by_ryvex(&source, level, &[]));
            assert_eq!(out.lines().count(), 1, "{} {level:?}", m.name());
            assert_ne!(status, Some(0), "{} {level:?}", m.name());
        }
    }
}

/// The statements that jump (`linux/asm_goto.c`), as with clang: some with
/// more values around than there are registers, one to a block too far for
/// its instruction, and the places of the labels noted in a section.
#[test]
fn statements_that_jump() {
    for m in [X86_64, I686, AARCH64, RISCV64, RISCV32] {
        let Some(clang) = m.tools() else { continue };
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linux/asm_goto.c");
        let run = |name: &str, object: &[u8]| m.run(name, &[&m.system(), object]);
        let want = run("goto-cc", &m.by_clang(clang, &source, &[]));
        assert_eq!((want.0.lines().count(), want.1), (20, Some(0)), "{}: {}", m.name(), want.0);
        for level in [Level::O0, Level::O1, Level::O2] {
            assert_eq!(run("goto", &m.by_ryvex(&source, level, &[])), want, "{} {level:?}", m.name());
        }
    }
}

#[test]
fn constructors_of_static_executables_on_x86_64_and_i686() {
    constructors_of_static_executables(X86_64);
    constructors_of_static_executables(I686);
}

#[test]
fn constructors_of_static_executables_on_aarch64_and_riscv64() {
    constructors_of_static_executables(AARCH64);
    constructors_of_static_executables(RISCV64);
}

#[test]
fn constructors_of_static_executables_on_the_other_targets() {
    for m in [LOONGARCH64, PPC64LE, MIPS64EL, MIPS64, S390X, PPC64, SPARC64, RISCV32, ARMV7] {
        constructors_of_static_executables(m);
    }
}

/// The symbols of two files of C, `linux/symbols.c`: weak definitions that
/// the other file replaces or not, symbols that may be absent, `weakref`,
/// other names, definitions placed in sections and read between the two
/// symbols of the section, constructors placed in `.init_array`. Each file
/// is compiled by ryvex-c (at -O0 and -O2) or by clang, in every
/// combination, and linked in both orders, on which the choice between two
/// weak definitions depends: by `ld.lld` with the C library of the target
/// or without, by GNU ld on an x86-64 host, where GCC compiles the files
/// too, and by RYVEX alone, which leaves out what nothing names, folds
/// identical functions and links again the objects it keeps. Every program prints what clang's does.
fn symbols_of_two_files(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linux/symbols.c");
    // The C library of big-endian PowerPC64 is of ELFv1.
    let libc = if m.arch == Arch::Ppc64 { None } else { m.libc(clang) };
    let system = if libc.is_none() { m.system_with_startup() } else { vec![] };
    let host = m.arch == Arch::X86_64 && m.qemu().is_none();
    let run = |name: &str, objects: [&[u8]; 2]| -> Vec<(&str, (String, Option<i32>))> {
        let mut runs = vec![(
            "ld.lld",
            match &libc {
                Some(libc) => m.run_with_libc(name, &objects, libc),
                None => m.run(name, &[&system, objects[0], objects[1]]),
            },
        )];
        if host && have("cc") {
            let dir = TempDir::new(&format!("{name}-gnu-ld"));
            let mut cc = Command::new("cc");
            cc.current_dir(&dir.0).arg("-no-pie");
            for (i, o) in objects.iter().enumerate() {
                std::fs::write(dir.0.join(format!("{i}.o")), o).unwrap();
                cc.arg(format!("{i}.o"));
            }
            let out = cc.args(["-o", "program"]).output().unwrap();
            assert!(out.status.success(), "{name}: cc: {}", String::from_utf8_lossy(&out.stderr));
            let out = Command::new(dir.0.join("program")).output().unwrap();
            runs.push(("cc", (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code())));
        }
        runs
    };
    let halves = [&["FIRST"][..], &["SECOND"]];
    let of_clang = halves.map(|d| m.by_clang(clang, &source, d));
    // The two orders of the files on the command of the linker.
    let orders = [[0, 1], [1, 0]];
    let want = orders.map(|[a, b]| run("symbols-cc", [&of_clang[a], &of_clang[b]]).remove(0).1);
    for (i, (text, status)) in want.iter().enumerate() {
        let first = [1, 2][i];
        assert!(text.starts_with(&format!("weak function: {first}\n")), "{}: {text}", m.name());
        assert!(text.lines().count() == 51 && *status == Some(9), "{}: {status:?} {text}", m.name());
    }
    let mut programs = 0;
    let mut check = |what: &str, order: usize, got: (String, Option<i32>)| {
        let want = &want[order];
        assert!(got == *want, "{} {what}: {:?} {}", m.name(), got.1, difference(&got.0, &want.0));
        programs += 1;
    };
    let mut others = vec![(clang.to_string(), of_clang)];
    if host && have("gcc") {
        others.push(("gcc".into(), halves.map(|d| m.by_clang("gcc", &source, d))));
    }
    for level in [Level::O0, Level::O2] {
        let modules = halves.map(|d| {
            ryvex_c::compile_unit(&source, &m.options(level, d)).unwrap_or_else(|e| panic!("{}: {e}", m.name())).module
        });
        let objects = halves.map(|d| m.by_ryvex(&source, level, d));
        for (i, order) in orders.iter().enumerate() {
            for (other, of_other) in &others {
                for by_ryvex in [[true, false], [false, true], [true, true]] {
                    let of = order.map(|half| if by_ryvex[half] { &objects[half] } else { &of_other[half] });
                    let who = by_ryvex.map(|r| if r { "ryvex-c" } else { other });
                    for (linker, got) in run(&format!("symbols-{level:?}"), of.map(|o| &o[..])) {
                        let what =
                            format!("at {level:?}, main by {}, the rest by {}, {order:?}, {linker}", who[0], who[1]);
                        check(&what, i, got);
                    }
                }
            }
            // By RYVEX, as it is, optimized while it is linked, and linked
            // again from the objects the executable keeps.
            let link = |options| {
                let modules = order.map(|half| modules[half].clone()).to_vec();
                linkopt::with(options, || m.executable_of(modules)).0
            };
            let kept = link(linkopt::Options { emit_relocs: true, ..Default::default() });
            let again = linkopt::relink(&kept, &linkopt::Options::all()).unwrap().0;
            let gc = linkopt::Options { gc: true, ..Default::default() };
            let icf = linkopt::Options { icf: true, ..Default::default() };
            let ways = [
                ("as it is", link(linkopt::Options::default())),
                ("without what nothing names", link(gc)),
                ("identical functions folded", link(icf)),
                ("optimized", link(linkopt::Options::all())),
                ("with its objects", kept),
                ("linked again", again),
            ];
            for (what, exe) in ways {
                let got = m.run_executable(&format!("symbols-{level:?}-own"), &exe);
                check(&format!("at {level:?}, {order:?}, linked by RYVEX, {what}"), i, got);
            }
        }
    }
    eprintln!("{}: the symbols of two files, {programs} programs as clang's", m.name());
}

/// `linux/ctors.c` in the static executables of RYVEX, and by clang and
/// GCC with GNU ld on an x86-64 host: the constructors in the order of the
/// startup code (`ld.lld` leaves `.ctors` where nothing reads it).
fn constructors_by_their_section(m: Machine) {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linux/ctors.c");
    let want = |text: &str| text.replace('\0', "") == "before_all prioritized first second main end second ";
    if m.arch == Arch::X86_64 && m.qemu().is_none() {
        for compiler in ["clang", "gcc"].into_iter().filter(|c| have(c)) {
            let dir = TempDir::new(&format!("ctors-{compiler}"));
            let program = dir.0.join("program");
            let mut command = Command::new(compiler);
            command.args(["-w", "-no-pie", "-fuse-ld=bfd"]).arg(&source).arg("-o").arg(&program);
            let out = command.output().unwrap();
            assert!(out.status.success(), "{compiler}: {}", String::from_utf8_lossy(&out.stderr));
            let out = Command::new(&program).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            assert!(want(&text) && out.status.code() == Some(3), "{compiler}: {:?} {text}", out.status);
        }
    }
    if m.qemu().is_some_and(|q| !have(q)) {
        eprintln!("no {}: skipped", m.qemu);
        return;
    }
    for (level, defines) in [(Level::O0, &[][..]), (Level::O2, &[]), (Level::O0, &["ARRAYS"]), (Level::O2, &["ARRAYS"])]
    {
        let c = ryvex_c::compile_unit(&source, &m.options(level, defines));
        let c = c.unwrap_or_else(|e| panic!("{}: {e}", m.name()));
        assert!(ryvex_c::is_freestanding(&c.module), "{}", m.name());
        let (text, status) = m.run_executable(&format!("ctors-{level:?}"), &m.executable(&c.module));
        assert!(want(&text) && status == Some(3), "{} at {level:?}: {status:?} {text}", m.name());
    }
}

/// The bounds of a section of the file come from the linker of RYVEX: they
/// do not make a program need the C library. Those of a section that is not
/// there do.
#[test]
fn the_bounds_of_a_section_need_no_c_library() {
    for (section, alone) in [("rows", true), ("nothing", false)] {
        let text = format!(
            "static int row __attribute__((section(\"rows\"), used)) = 9;
             extern int __start_{section}[], __stop_{section}[];
             int main(void) {{ return __stop_{section} - __start_{section} + __start_{section}[0]; }}"
        );
        for m in [X86_64, AARCH64, S390X, ARMV7] {
            let module = ryvex_c::compile_str("bounds.c", &text, &m.options(Level::O2, &[])).unwrap();
            assert_eq!(ryvex_c::is_freestanding(&module), alone, "{}: {section}", m.name());
            if alone && m.qemu().is_none_or(have) {
                let (_, status) = m.run_executable("bounds", &m.executable(&module));
                assert_eq!(status, Some(10), "{}", m.name());
            }
        }
    }
}

#[test]
fn symbols_of_two_files_on_x86_64_and_i686() {
    symbols_of_two_files(X86_64);
    symbols_of_two_files(I686);
}

#[test]
fn symbols_of_two_files_on_aarch64_and_riscv64() {
    symbols_of_two_files(AARCH64);
    symbols_of_two_files(RISCV64);
}

#[test]
fn symbols_of_two_files_on_the_other_targets() {
    for m in [LOONGARCH64, PPC64LE, MIPS64EL, MIPS64, S390X, PPC64, SPARC64, RISCV32, ARMV7] {
        symbols_of_two_files(m);
    }
}

#[test]
fn constructors_by_their_section_on_every_target() {
    for m in
        [X86_64, I686, AARCH64, RISCV64, LOONGARCH64, PPC64LE, MIPS64EL, MIPS64, S390X, PPC64, SPARC64, RISCV32, ARMV7]
    {
        constructors_by_their_section(m);
    }
}

/// `_Thread_local` with the C library of the target, where RYVEX reaches
/// the variables of ELF: `android/thread_local.c` in its two sides, each by
/// ryvex-c and by clang, prints from its threads what clang's two sides do.
#[test]
fn thread_local_variables_of_linux() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/android/thread_local.c");
    let sides: [&[&str]; 2] = [&["SIDE_A"], &["SIDE_B"]];
    let mut machines = 0;
    for m in
        [X86_64, I686, AARCH64, RISCV64, LOONGARCH64, PPC64LE, PPC64_ELFV1, MIPS64EL, MIPS64, S390X, SPARC64, ARMV7]
    {
        let Some(clang) = m.tools() else { continue };
        let Some(libc) = m.libc(clang) else { continue };
        let dir = TempDir::new(&format!("tls-{}", m.name()));
        let by_clang = sides.map(|d| {
            let o = dir.0.join("c.o");
            let out = Command::new(libc.clang)
                .args(&libc.flags)
                .envs(libc.env.iter().map(|(k, v)| (k, v)))
                .args(m.flags)
                .args(["-std=gnu17", "-w", "-O1", "-c"])
                .args(d.iter().map(|d| format!("-D{d}")))
                .arg(&source)
                .arg("-o")
                .arg(&o)
                .output()
                .unwrap();
            assert!(out.status.success(), "clang for {}: {}", m.name(), String::from_utf8_lossy(&out.stderr));
            std::fs::read(&o).unwrap()
        });
        let want = m.run_with_libc("tls-cc", &[&by_clang[0], &by_clang[1]], &libc);
        assert!(want.0.lines().count() >= 5 && want.1 == Some(0), "{}: {want:?}", m.name());
        let include = cross_usr().join(m.triple).join("include");
        for level in [Level::O0, Level::O2] {
            let by_ryvex = sides.map(|d| {
                let mut options = m.options(level, d);
                if include.is_dir() {
                    options.system_include_dirs = Some(vec![include.clone()]);
                }
                let c = ryvex_c::compile_unit(&source, &options).unwrap_or_else(|e| panic!("{}: {e}", m.name()));
                elf::write_object(&m.backend(&c.module)).unwrap()
            });
            for (what, a, b) in [
                ("rr", &by_ryvex[0], &by_ryvex[1]),
                ("rc", &by_ryvex[0], &by_clang[1]),
                ("cr", &by_clang[0], &by_ryvex[1]),
            ] {
                let got = m.run_with_libc(&format!("tls-{level:?}-{what}"), &[a, b], &libc);
                assert!(got == want, "{} at {level:?}, {what}: {:?} {}", m.name(), got.1, difference(&got.0, &want.0));
            }
        }
        machines += 1;
    }
    eprintln!("thread-local variables of Linux: {machines} machines, each side by each compiler");
}

/// What a program prints, its status and its error output, compiled with
/// `_FORTIFY_SOURCE=2` and the defines given, by ryvex-c at a level with
/// the headers of the C library of the target, or by clang (`None`) at the
/// same level, and linked statically with that library.
fn fortified_run(
    m: Machine,
    libc: &Libc,
    path: &Path,
    by_ryvex: bool,
    level: Level,
    defines: &[&str],
) -> (String, bool, String) {
    let mut defines = defines.to_vec();
    defines.push("_FORTIFY_SOURCE=2");
    glibc_run(m, libc, path, by_ryvex, level, &defines)
}

/// A program of one file compiled by ryvex-c or by clang with the headers
/// of the target, linked with its C library and run: what it printed,
/// whether it succeeded, and what it wrote on the standard error.
fn glibc_run(
    m: Machine,
    libc: &Libc,
    path: &Path,
    by_ryvex: bool,
    level: Level,
    defines: &[&str],
) -> (String, bool, String) {
    let name = path.file_stem().unwrap().to_str().unwrap();
    let who = if by_ryvex { "ryvex" } else { "clang" };
    let dir = TempDir::new(&format!("glibc-{}-{name}-{who}-{level:?}", m.name()));
    let program = dir.0.join("program");
    let flag = match level {
        Level::O0 => "-O0",
        Level::O1 => "-O1",
        Level::O2 => "-O2",
    };
    let mut link = Command::new(libc.clang);
    link.args(&libc.flags).envs(libc.env.iter().map(|(k, v)| (k, v)));
    if by_ryvex {
        let mut options = m.options(level, defines);
        let include = cross_usr().join(m.triple).join("include");
        if include.is_dir() {
            options.system_include_dirs = Some(vec![include]);
        }
        let c = ryvex_c::compile_unit(path, &options).unwrap_or_else(|e| panic!("{name} for {}: {e}", m.name()));
        let object = dir.0.join("program.o");
        std::fs::write(&object, elf::write_object(&m.backend(&c.module)).unwrap()).unwrap();
        link.arg(&object);
    } else {
        link.args(m.flags).args(["-std=gnu17", "-w", flag]).args(defines.iter().map(|d| format!("-D{d}"))).arg(path);
    }
    let built = link.args(&libc.math).args(["-lpthread", "-o"]).arg(&program).output().unwrap();
    assert!(built.status.success(), "{} {name} by {who}: {}", m.name(), String::from_utf8_lossy(&built.stderr));
    let out = match m.qemu() {
        Some(qemu) => Command::new(qemu).arg(&program).output().unwrap(),
        None => Command::new(&program).output().unwrap(),
    };
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (text(&out.stdout), out.status.success(), text(&out.stderr))
}

/// `_FORTIFY_SOURCE=2` with the headers and the C library of the target
/// (see the module): what ryvex-c's programs do is what clang's do.
fn fortified_with_glibc(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let Some(libc) = m.libc(clang) else { return };
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fortify");
    let (checks, overflow) = (dir.join("checks.c"), dir.join("overflow.c"));
    // The C libraries unpacked without the headers of Linux have no
    // sockets.
    let include = cross_usr().join(m.triple).join("include");
    let without: &[&str] =
        if include.is_dir() && !include.join("asm/socket.h").exists() { &["WITHOUT_SOCKETS"] } else { &[] };
    let sizes = dir.join("object_size.c");
    let mut stopped = 0;
    for level in [Level::O0, Level::O1, Level::O2] {
        let want = fortified_run(m, &libc, &sizes, false, level, &[]);
        let got = fortified_run(m, &libc, &sizes, true, level, &[]);
        assert!(got == want, "{} object sizes at {level:?}: {}", m.name(), difference(&got.0, &want.0));
        let want = fortified_run(m, &libc, &checks, false, level, without);
        let got = fortified_run(m, &libc, &checks, true, level, without);
        assert!(want.1, "{} checks by clang at {level:?}: {}", m.name(), want.2);
        assert!(got == want, "{} checks at {level:?}: {} {}", m.name(), got.2, difference(&got.0, &want.0));
        for defines in [&["ON_STACK"][..], &[]] {
            let want = fortified_run(m, &libc, &overflow, false, level, defines);
            let got = fortified_run(m, &libc, &overflow, true, level, defines);
            let what = format!("{} overflow {defines:?} at {level:?}", m.name());
            assert_eq!(want.1, level == Level::O0, "{what}: clang's program: {}", want.2);
            assert_eq!((got.0.as_str(), got.1), (want.0.as_str(), want.1), "{what}: {}", got.2);
            if !got.1 {
                assert!(got.2.contains("*** buffer overflow detected ***"), "{what}: {}", got.2);
                stopped += 1;
            }
        }
    }
    eprintln!("{}: _FORTIFY_SOURCE=2 with glibc as clang's, {stopped} overflows stopped", m.name());
}

#[test]
fn fortified_programs_with_glibc_on_x86_64_and_i686() {
    fortified_with_glibc(X86_64);
    fortified_with_glibc(I686);
}

#[test]
fn fortified_programs_with_glibc_on_the_other_targets() {
    for m in [RISCV64, ARMV7_GLIBC, LOONGARCH64, S390X, PPC64LE] {
        fortified_with_glibc(m);
    }
}

/// What `linux/threads.c` prints: no update lost, no message read before it
/// is written.
const THREADS: &str =
    "byte 1 1\nshort 1\nint 1\nwide 1\nfloat 1\npointer 1 1\nproduct 1\nsync 1\nlocked 1\norder 0\nmessages 1\n";

/// Atomic operations between the threads of a program, `linux/threads.c`,
/// and the operations on floats of `linux/fenv_access.c`,
/// `linux/fenv_integers.c` and `linux/fenv_half.c`, where
/// `#pragma STDC FENV_ACCESS` is `ON`, linked with the C library of the
/// target, at -O0 and -O2. The second
/// prints what clang's program prints on x86-64: for several targets
/// (LoongArch64, MIPS64, SPARC64, ARMv7) clang does not follow the pragma,
/// and says so. The others check themselves, as neither clang nor GCC raises
/// every exception of these conversions.
fn threads_and_the_environment_of_floats(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let Some(libc) = m.libc(clang) else { return };
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linux");
    let (threads, floats) = (dir.join("threads.c"), dir.join("fenv_access.c"));
    let Some(reference) = X86_64.tools().and_then(|clang| X86_64.libc(clang)) else { return };
    let long: &[&str] = if m.ilp32() { &["LONG=int"] } else { &["LONG=long"] };
    let want = glibc_run(X86_64, &reference, &floats, false, Level::O0, long);
    assert!(want.1, "{}: {}", m.name(), want.2);
    // An emulator may lose the rounding mode, clang's program says so.
    let environment = glibc_run(m, &libc, &dir.join("rounding_mode.c"), false, Level::O0, &[]).1;
    if !environment {
        assert!(m.qemu().is_some(), "{}: the rounding mode set is not the one read", m.name());
        eprintln!("{}: the emulator does not keep the rounding mode: floats skipped", m.name());
    }
    for level in [Level::O0, Level::O2] {
        // Fewer turns under an emulator.
        let turns: &[&str] = if m.qemu().is_some() { &["TURNS=4000"] } else { &[] };
        let got = glibc_run(m, &libc, &threads, true, level, turns);
        assert!(got.1, "{} threads at {level:?}: {}", m.name(), got.2);
        assert!(got.0 == THREADS, "{} threads at {level:?}: {}", m.name(), difference(&got.0, THREADS));
        if !environment {
            continue;
        }
        let got = glibc_run(m, &libc, &floats, true, level, long);
        assert!(got.1, "{} floats at {level:?}: {}", m.name(), got.2);
        assert!(got.0 == want.0, "{} floats at {level:?}: {}", m.name(), difference(&got.0, &want.0));
        for checks in ["fenv_integers.c", "fenv_half.c"] {
            let got = glibc_run(m, &libc, &dir.join(checks), true, level, &[]);
            let errors: String =
                got.0.lines().filter(|l| *l != "0 errors").take(20).map(|l| format!("{l}\n")).collect();
            assert!(got.1 && got.0.starts_with("0 errors\n"), "{} {checks} at {level:?}: {errors}{}", m.name(), got.2);
        }
    }
}

/// Functions that say nothing of the environment of floats, called in each
/// rounding mode (`linux/rounding_modes.c`): each target gives what clang
/// gives on RISC-V 64, bit for bit. (Not x86-64, whose `round` is right to
/// nearest only, as clang's with SSE4.1.)
#[test]
fn functions_called_in_every_rounding_mode() {
    let Some(clang) = RISCV64.tools() else { return };
    let Some(libc) = RISCV64.libc(clang) else { return };
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linux/rounding_modes.c");
    let want = glibc_run(RISCV64, &libc, &source, false, Level::O0, &[]);
    assert!(want.1 && want.0.lines().count() > 500, "{}", want.2);
    for m in [RISCV64, I686, AARCH64, LOONGARCH64, PPC64LE, S390X, MIPS64EL, SPARC64, ARMV7_GLIBC] {
        let Some(libc) = m.tools().and_then(|clang| m.libc(clang)) else { continue };
        for level in [Level::O0, Level::O2] {
            let got = glibc_run(m, &libc, &source, true, level, &[]);
            assert!(got.1, "{} at {level:?}: {}", m.name(), got.2);
            assert!(got.0 == want.0, "{} at {level:?}: {}", m.name(), difference(&got.0, &want.0));
        }
    }
}

/// The same conversions, `linux/fenv_integers.c`, on RISC-V 32, which has no
/// C library here: the rounding mode and the exceptions are read and written
/// by functions clang compiles.
#[test]
fn conversions_in_the_environment_of_floats_on_riscv32() {
    let m = RISCV32;
    let Some(clang) = m.tools() else { return };
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linux");
    let registers = m.by_clang(clang, &dir.join("riscv_fenv.c"), &[]);
    let system = m.system();
    for level in [Level::O0, Level::O2] {
        let c = ryvex_c::compile_unit(&dir.join("fenv_integers.c"), &m.options(level, &["BARE"])).unwrap();
        let object = elf::write_object(&m.backend(&c.module)).unwrap();
        let (_, status) = m.run(&format!("integers-{level:?}"), &[&system, &object, &registers]);
        assert_eq!(status, Some(0), "{level:?}: the line of the first error, modulo 251, and 1");
    }
}

/// The builtins that stand for functions of the C library or count bits,
/// `linux/library_builtins.c`, and the addresses of frames,
/// `linux/frames.c`: what ryvex-c's programs print is what clang's do (those
/// of x86-64 for big-endian PowerPC64, where clang 21 calls functions for
/// another `long double` than that of the library).
fn builtins_of_clang(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let Some(libc) = m.libc(clang) else { return };
    for name in ["library_builtins.c", "frames.c"] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linux").join(name);
        let want = if m.abi == Abi::Elfv1 {
            let Some(reference) = X86_64.tools().and_then(|clang| X86_64.libc(clang)) else { return };
            glibc_run(X86_64, &reference, &path, false, Level::O0, &[])
        } else {
            glibc_run(m, &libc, &path, false, Level::O0, &[])
        };
        assert!(want.1, "{} {name} by clang: {}", m.name(), want.2);
        for level in [Level::O0, Level::O2] {
            let got = glibc_run(m, &libc, &path, true, level, &[]);
            assert!(got == want, "{} {name} at {level:?}: {} {}", m.name(), got.2, difference(&got.0, &want.0));
        }
    }
    eprintln!("{}: the builtins of the library, of bits and of frames as clang's", m.name());
}

#[test]
fn builtins_of_clang_on_x86_64_and_i686() {
    builtins_of_clang(X86_64);
    builtins_of_clang(I686);
}

#[test]
fn builtins_of_clang_on_the_other_targets() {
    for m in [AARCH64, RISCV64, LOONGARCH64, PPC64LE, PPC64_ELFV1, S390X, MIPS64EL, MIPS64, SPARC64, ARMV7_GLIBC] {
        builtins_of_clang(m);
    }
}

#[test]
fn threads_and_the_environment_of_floats_on_x86_64_and_i686() {
    threads_and_the_environment_of_floats(X86_64);
    threads_and_the_environment_of_floats(I686);
}

#[test]
fn threads_and_the_environment_of_floats_on_the_other_targets() {
    for m in [
        AARCH64,
        RISCV64,
        LOONGARCH64,
        PPC64LE,
        PPC64_ELFV1,
        S390X,
        MIPS64EL,
        MIPS64,
        SPARC64,
        ARMV7_GLIBC,
        ARMV7_GLIBC_THUMB,
    ] {
        threads_and_the_environment_of_floats(m);
    }
}

/// Values computed before `setjmp` and read after its second return alone,
/// more than the registers hold, while the way of the first return keeps as
/// many of its own: a program of the IR, as the importer of LLVM IR makes
/// them (those of C stay in the slots of their variables). `main` returns 0.
fn values_across_setjmp() -> String {
    use std::fmt::Write;
    const N: usize = 24;
    let mut s = String::from(
        "data mut @back align 16 = zeroes 4096
data mut @one align 4 = \"\\x01\\x01\\x01\\x01\"
fn @thrower(i32) -> i32 noinline {
b0:
  v0:i32 = param 0
  v1:i32 = iconst 40
  v2:i8 = icmp eq v0, v1
  br v2, b1, b2
b1:
  v3:ptr = addr @back
  v4:i32 = iconst 7
  call @longjmp(v3, v4)
  trap
b2:
  ret v0
}
fn @f(i32) -> i32 noinline {
b0:
  v0:i32 = param 0
  v1:ptr = addr @one
  v2:i32 = load v1
",
    );
    // Before: `k * one`.
    for k in 0..N {
        let _ = writeln!(s, "  v{}:i32 = iconst {}\n  v{}:i32 = mul v2, v{}", 10 + k, k + 1, 100 + k, 10 + k);
    }
    s.push_str("  v3:ptr = addr @back\n  v4:i32 = call @_setjmp(v3)\n  br v4, b2, b1\nb1:\n");
    for k in 0..N {
        let _ = writeln!(s, "  v{}:i32 = call @thrower(v{})", 200 + k, 10 + k);
    }
    s.push_str("  v5:i32 = call @thrower(v0)\n");
    let sum = |s: &mut String, from: usize, into: usize| {
        let _ = writeln!(s, "  v{}:i32 = mul v{}, v{}", into, from, from);
        for k in 1..N {
            let _ = writeln!(s, "  v{}:i32 = xor v{}, v{}", into + k, into + k - 1, from + k);
        }
        let _ = writeln!(s, "  ret v{}", into + N - 1);
    };
    sum(&mut s, 200, 300);
    s.push_str("b2:\n");
    sum(&mut s, 100, 400);
    let one = 0x0101_0101i32;
    let want = (2..=N as i32).fold(one.wrapping_mul(one), |a, k| a ^ one.wrapping_mul(k));
    let _ = write!(
        s,
        "}}
export fn @main() -> i32 {{
b0:
  v0:i32 = iconst 40
  v1:i32 = call @f(v0)
  v2:i32 = iconst {want}
  v3:i32 = xor v1, v2
  v4:i32 = iconst 0
  v5:i8 = icmp ne v3, v4
  v6:i32 = zext v5
  ret v6
}}
"
    );
    s
}

/// What is read after the second return of `setjmp` is found where it was:
/// on SPARC64 the registers a function keeps are not in a `jmp_buf`, and on
/// ARMv7 values never live together share their places in the frame.
fn setjmp_returns_twice(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let Some(libc) = m.libc(clang) else { return };
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linux/setjmp.c");
    for level in [Level::O0, Level::O1, Level::O2] {
        let got = glibc_run(m, &libc, &path, true, level, &[]);
        assert_eq!((got.0.as_str(), got.1), ("right\n", true), "{} at {level:?}: {}", m.name(), got.2);
    }
    let module = ryvex_ir::parse::module(&values_across_setjmp()).unwrap();
    ryvex_ir::verify::module(&module).unwrap();
    let dir = TempDir::new(&format!("setjmp-values-{}", m.name()));
    let (object, program) = (dir.0.join("values.o"), dir.0.join("values"));
    std::fs::write(&object, elf::write_object(&m.backend(&module)).unwrap()).unwrap();
    let mut link = Command::new(libc.clang);
    link.args(&libc.flags).envs(libc.env.iter().map(|(k, v)| (k, v))).arg(&object).arg("-o").arg(&program);
    let built = link.output().unwrap();
    assert!(built.status.success(), "{}: {}", m.name(), String::from_utf8_lossy(&built.stderr));
    let out = match m.qemu() {
        Some(qemu) => Command::new(qemu).arg(&program).output().unwrap(),
        None => Command::new(&program).output().unwrap(),
    };
    assert_eq!(out.status.code(), Some(0), "{}: values across setjmp", m.name());
}

/// `_Atomic _Complex` numbers of 2 to 32 bytes (`linux/atomic_complex.c`):
/// every operation prints what it does compiled by clang, and threads of
/// both compilers, 2 of each, change the same objects, by the instructions
/// of the target or by libatomic, without losing a sum nor seeing a number
/// half written.
fn atomic_complex(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let Some(libc) = m.libc(clang) else { return };
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linux/atomic_complex.c");
    let dir = TempDir::new(&format!("atomic-complex-{}", m.name()));
    let (peer, reference) = (dir.0.join("peer.o"), dir.0.join("reference.o"));
    for (object, defines) in [(&peer, &["-DPEER"][..]), (&reference, &[])] {
        let mut cc = Command::new(clang);
        cc.args(&libc.flags).args(m.flags).args(["-std=gnu17", "-w", "-O1", "-c"]).args(defines);
        let out = cc.arg(&source).arg("-o").arg(object).output().unwrap();
        assert!(out.status.success(), "{}: {}", m.name(), String::from_utf8_lossy(&out.stderr));
    }
    let run = |main: &Path, name: &str| {
        let program = dir.0.join(name);
        let mut link = Command::new(clang);
        link.args(&libc.flags).envs(libc.env.iter().map(|(k, v)| (k, v))).arg(main).arg(&peer);
        let out = link.arg("-latomic").args(&libc.math).args(["-lpthread", "-o"]).arg(&program).output().unwrap();
        assert!(out.status.success(), "{} {name}: {}", m.name(), String::from_utf8_lossy(&out.stderr));
        let out = m.command(&program).output().unwrap();
        assert!(out.status.success(), "{} {name}: {:?}", m.name(), out);
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let want = run(&reference, "clang");
    assert!(want.ends_with("clongdouble: sum 1, halved 0\n") && want.lines().count() > 270, "{}: {want}", m.name());
    for level in [Level::O0, Level::O1, Level::O2] {
        let mut options = m.options(level, &[]);
        let include = cross_usr().join(m.triple).join("include");
        if include.is_dir() {
            options.system_include_dirs = Some(vec![include]);
        }
        let c = ryvex_c::compile_unit(&source, &options).unwrap_or_else(|e| panic!("{}: {e}", m.name()));
        let object = dir.0.join(format!("{level:?}.o"));
        std::fs::write(&object, elf::write_object(&m.backend(&c.module)).unwrap()).unwrap();
        let got = run(&object, &format!("{level:?}"));
        assert!(got == want, "{} at {level:?}: {}", m.name(), difference(&got, &want));
    }
}

#[test]
fn atomic_complex_numbers_on_every_target() {
    for m in [
        X86_64,
        I686,
        AARCH64,
        RISCV64,
        LOONGARCH64,
        PPC64LE,
        PPC64_ELFV1,
        S390X,
        MIPS64EL,
        MIPS64,
        SPARC64,
        ARMV7_GLIBC,
        ARMV7_GLIBC_THUMB,
    ] {
        atomic_complex(m);
    }
}

/// `__builtin_setjmp` and `__builtin_longjmp` between ryvex-c and clang, in
/// both directions and at both levels (`abi/builtin_setjmp.c`); on AArch64,
/// where clang has neither, the same instructions written in the program.
fn builtin_setjmp(m: Machine) {
    let Some(clang) = m.tools() else { return };
    let checks = both_ways(m, clang, "builtin_setjmp.c", 240);
    eprintln!("{}: {checks} checks of __builtin_setjmp, each in both directions, against {clang}", m.name());
}

#[test]
fn ryvex_c_and_clang_come_back_to_each_other_on_x86_64() {
    builtin_setjmp(X86_64);
}

#[test]
fn ryvex_c_and_clang_come_back_to_each_other_on_x86_64_with_avx2() {
    builtin_setjmp(X86_64_AVX2);
}

#[test]
fn ryvex_c_and_clang_come_back_to_each_other_on_aarch64() {
    builtin_setjmp(AARCH64);
}

#[test]
fn setjmp_returns_twice_on_every_target() {
    for m in [
        X86_64,
        I686,
        AARCH64,
        RISCV64,
        LOONGARCH64,
        PPC64LE,
        PPC64_ELFV1,
        S390X,
        MIPS64EL,
        MIPS64,
        SPARC64,
        ARMV7_GLIBC,
        ARMV7_GLIBC_THUMB,
    ] {
        setjmp_returns_twice(m);
    }
}
