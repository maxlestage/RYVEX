//! The processor the code of x86-64 is for: the extensions of its
//! instruction set the backend may use beyond the baseline of the
//! architecture (SSE2, which every x86-64 has).
//!
//! By default the code is that of the baseline, as clang makes it without
//! `-march`: it runs on every x86-64. A build that names a processor
//! (`ryvex cc -msse4.1`, `-mavx`, `-march=x86-64-v2`, `-march=x86-64-v3`,
//! `-march=native`; the attributes `"target-cpu"` and `"target-features"`
//! that clang and rustc write in LLVM IR) lets the backend of x86-64
//! compute the vectors of 16 bytes with what SSSE3, SSE4.1 and SSE4.2 add
//! (`pmulld`, `pshufb`, `pblendw`, `palignr`, `pextrd`, `pinsrd`, `pcmpeqq`,
//! `pcmpgtq`, `pminud`...), and with AVX every instruction of SSE, of the
//! vectors and of the floats, in the encodings of VEX, whose three
//! operands spare the copies before each operation; the vectors of 32
//! bytes are in the ymm registers. With FMA (`-mfma`, `-march=haswell`,
//! `-march=x86-64-v3`, but not `-mavx2`, as clang has it), the
//! multiplication-additions of floats are `vfmadd231sd` and its family
//! rather than calls to `fma` ([`crate::fma`]).
//!
//! The same options name the processor of i686 code (whose baseline is
//! SSE2 too, clang's `pentium4`): its backend computes the roundings of
//! floats by `roundsd` with SSE4.1 and the multiplication-additions by
//! `vfmadd231sd` with FMA; its vectors are computed lane by lane.
//!
//! The code of AArch64 is that of ARMv8.0; what its programs may use beyond
//! by name is in [`mod@aarch64`].
//!
//! The code of RISC-V is for the processors of Linux, which have the
//! instructions of 16 bits, or for those without ([`mod@riscv`]).
//!
//! What a processor has is per thread ([`with`], [`scoped`]), as the layout
//! of the code ([`crate::layout`]) and its position ([`crate::pic`]) are;
//! [`Features::key`] is part of the key of the code kept by an incremental
//! build ([`crate::reuse`]): nothing for the baseline, whose keys stay those
//! of before.

mod aarch64;
mod riscv;

pub use riscv::{compressed, extended_words};
use std::borrow::Cow;
use std::cell::Cell;

/// Extensions of x86-64 beyond SSE2; those of AArch64 beyond ARMv8.0 are
/// other bits (see [`mod@aarch64`]), and what a processor of RISC-V may lack
/// the last one ([`Features::NO_C`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Features(u64);

/// The extensions RYVEX knows: their names in LLVM and in the options of
/// clang (`-msse4.1`), the macro clang defines for each, the extensions
/// each implies (as LLVM has them). The backend chooses its instructions by
/// the first eight; the others are those a C program may use by the
/// functions of `<immintrin.h>`.
const KNOWN: [(&str, Features, &str, Features); 22] = [
    ("sse3", Features::SSE3, "__SSE3__", Features(0)),
    ("ssse3", Features::SSSE3, "__SSSE3__", Features::SSE3),
    ("sse4.1", Features::SSE4_1, "__SSE4_1__", Features::SSSE3),
    ("sse4.2", Features::SSE4_2, "__SSE4_2__", Features(Features::SSE4_1.0 | Features::POPCNT.0 | Features::CRC32.0)),
    ("popcnt", Features::POPCNT, "__POPCNT__", Features(0)),
    ("avx", Features::AVX, "__AVX__", Features::SSE4_2),
    ("avx2", Features::AVX2, "__AVX2__", Features::AVX),
    ("fma", Features::FMA, "__FMA__", Features::AVX),
    ("f16c", Features::F16C, "__F16C__", Features::AVX),
    ("aes", Features::AES, "__AES__", Features(0)),
    ("pclmul", Features::PCLMUL, "__PCLMUL__", Features(0)),
    ("sha", Features::SHA, "__SHA__", Features(0)),
    ("bmi", Features::BMI, "__BMI__", Features(0)),
    ("bmi2", Features::BMI2, "__BMI2__", Features(0)),
    ("lzcnt", Features::LZCNT, "__LZCNT__", Features(0)),
    ("movbe", Features::MOVBE, "__MOVBE__", Features(0)),
    ("rdrnd", Features::RDRND, "__RDRND__", Features(0)),
    ("rdseed", Features::RDSEED, "__RDSEED__", Features(0)),
    ("adx", Features::ADX, "__ADX__", Features(0)),
    ("fsgsbase", Features::FSGSBASE, "__FSGSBASE__", Features(0)),
    ("crc32", Features::CRC32, "__CRC32__", Features(0)),
    ("xsave", Features::XSAVE, "__XSAVE__", Features(0)),
];

/// Extensions of x86 that a function may name in its attribute `target` and
/// RYVEX has no use for: every x86-64 has the first ones; no code of RYVEX
/// needs the others, nor does it have their functions of `<immintrin.h>`.
const UNUSED: [&str; 39] = [
    "sse",
    "sse2",
    "mmx",
    "fxsr",
    "cx8",
    "cmov",
    "cx16",
    "sahf",
    "3dnow",
    "3dnowa",
    "sse4a",
    "fma4",
    "xop",
    "tbm",
    "lwp",
    "xsavec",
    "xsaveopt",
    "xsaves",
    "clflushopt",
    "clwb",
    "clzero",
    "prfchw",
    "prefetchi",
    "rtm",
    "hle",
    "pku",
    "rdpid",
    "waitpkg",
    "serialize",
    "gfni",
    "vaes",
    "vpclmulqdq",
    "avxvnni",
    "avxifma",
    "avxneconvert",
    "avxvnniint8",
    "avxvnniint16",
    "sha512",
    "movdiri",
];

/// The extensions of the processors [`CPUS`] names, each more than one
/// before it.
const NEHALEM: u64 = Features::X86_64_V2.0;
const WESTMERE: u64 = NEHALEM | Features::PCLMUL.0;
const SILVERMONT: u64 = WESTMERE | Features::MOVBE.0 | Features::RDRND.0;
const GOLDMONT: u64 = SILVERMONT | Features::AES.0 | Features::FSGSBASE.0 | Features::RDSEED.0 | GOLDMONT_MORE;
const GOLDMONT_MORE: u64 = Features::SHA.0 | Features::XSAVE.0;
const SANDYBRIDGE: u64 = WESTMERE | Features::AVX.0 | Features::XSAVE.0;
const IVYBRIDGE: u64 = SANDYBRIDGE | Features::F16C.0 | Features::FSGSBASE.0 | Features::RDRND.0;
const HASWELL: u64 = IVYBRIDGE | Features::X86_64_V3.0;
const BROADWELL: u64 = HASWELL | Features::ADX.0 | Features::RDSEED.0;
const SKYLAKE: u64 = BROADWELL | Features::AES.0;
const CANNONLAKE: u64 = SKYLAKE | Features::SHA.0;
const BULLDOZER: u64 = SANDYBRIDGE | Features::AES.0 | Features::LZCNT.0;
const PILEDRIVER: u64 = BULLDOZER | Features::BMI.0 | Features::F16C.0 | Features::FMA.0;

/// The processors named by `-march=` and `"target-cpu"` whose extensions
/// RYVEX knows: the generic levels of x86-64 (v4 has AVX-512 too, which
/// RYVEX does not use) and the processors of Intel and AMD, each with the
/// extensions clang gives it.
const CPUS: [(&[&str], Features); 23] = [
    (&["x86-64", "generic", "k8", "opteron", "athlon64", "athlon-fx"], Features(0)),
    (&["k8-sse3", "nocona"], Features::SSE3),
    (&["core2"], Features(Features::SSE3.0 | Features::SSSE3.0)),
    (&["atom", "bonnell"], Features(Features::SSE3.0 | Features::SSSE3.0 | Features::MOVBE.0)),
    (&["penryn"], Features(Features::SSE3.0 | Features::SSSE3.0 | Features::SSE4_1.0)),
    (&["amdfam10", "barcelona"], Features(Features::SSE3.0 | Features::POPCNT.0 | Features::LZCNT.0)),
    (&["btver1"], Features(Features::SSE3.0 | Features::SSSE3.0 | Features::POPCNT.0 | Features::LZCNT.0)),
    (&["x86-64-v2", "nehalem", "corei7"], Features::X86_64_V2),
    (&["westmere"], Features(WESTMERE)),
    (&["silvermont", "slm"], Features(SILVERMONT)),
    (&["goldmont", "goldmont-plus", "tremont"], Features(GOLDMONT)),
    (&["sandybridge", "corei7-avx"], Features(SANDYBRIDGE)),
    (&["ivybridge", "core-avx-i"], Features(IVYBRIDGE)),
    (&["bdver1"], Features(BULLDOZER)),
    (&["btver2"], Features(BULLDOZER | Features::BMI.0 | Features::F16C.0 | Features::MOVBE.0)),
    (&["bdver2"], Features(PILEDRIVER)),
    (&["bdver3"], Features(PILEDRIVER | Features::FSGSBASE.0)),
    (&["x86-64-v3", "x86-64-v4"], Features::X86_64_V3),
    (&["haswell", "core-avx2"], Features(HASWELL)),
    (&["broadwell"], Features(BROADWELL)),
    (&["bdver4"], Features(HASWELL | Features::AES.0)),
    (&["skylake", "skylake-avx512", "skx", "cascadelake", "cooperlake", "knl", "knm"], Features(SKYLAKE)),
    (
        &[
            "cannonlake",
            "icelake-client",
            "icelake-server",
            "tigerlake",
            "rocketlake",
            "alderlake",
            "raptorlake",
            "meteorlake",
            "arrowlake",
            "arrowlake-s",
            "lunarlake",
            "pantherlake",
            "gracemont",
            "sapphirerapids",
            "emeraldrapids",
            "graniterapids",
            "graniterapids-d",
            "sierraforest",
            "grandridge",
            "clearwaterforest",
            "diamondrapids",
            "znver1",
            "znver2",
            "znver3",
            "znver4",
            "znver5",
        ],
        Features(CANNONLAKE),
    ),
];

impl Features {
    /// SSE2 alone: every x86-64.
    pub const BASELINE: Features = Features(0);
    pub const SSE3: Features = Features(1);
    /// `pshufb`, `palignr`.
    pub const SSSE3: Features = Features(2);
    /// `pmulld`, `pblendw`, `pextrd`, `pinsrd`, `pcmpeqq`, `pminud`...
    pub const SSE4_1: Features = Features(4);
    /// `pcmpgtq`.
    pub const SSE4_2: Features = Features(8);
    pub const POPCNT: Features = Features(16);
    /// The encodings of VEX, of three operands.
    pub const AVX: Features = Features(32);
    /// `vpbroadcastb` and the other broadcasts.
    pub const AVX2: Features = Features(64);
    /// `vfmadd231sd` and its family: the fused multiplication-additions,
    /// in the encoding of VEX. Not part of AVX2: clang's `-mavx2` leaves it
    /// out.
    pub const FMA: Features = Features(128);
    /// The conversions between `float` and floats of 16 bits.
    pub const F16C: Features = Features(1 << 8);
    pub const AES: Features = Features(1 << 9);
    pub const PCLMUL: Features = Features(1 << 10);
    pub const SHA: Features = Features(1 << 11);
    /// `andn`, `bextr`, `blsi`, `blsr`, `blsmsk`, `tzcnt`.
    pub const BMI: Features = Features(1 << 12);
    /// `bzhi`, `mulx`, `pdep`, `pext`, `rorx` and the shifts without flags.
    pub const BMI2: Features = Features(1 << 13);
    pub const LZCNT: Features = Features(1 << 14);
    pub const MOVBE: Features = Features(1 << 15);
    pub const RDRND: Features = Features(1 << 16);
    pub const RDSEED: Features = Features(1 << 17);
    pub const ADX: Features = Features(1 << 18);
    pub const FSGSBASE: Features = Features(1 << 19);
    pub const CRC32: Features = Features(1 << 20);
    /// `xgetbv`, which says what registers the system saves. With AVX, as
    /// gcc and clang have it, unless it is taken away after.
    pub const XSAVE: Features = Features(1 << 21);
    /// `-march=x86-64-v2`: SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT (and the
    /// `crc32` of SSE4.2).
    pub const X86_64_V2: Features = Features(1 | 2 | 4 | 8 | 16 | 1 << 20);
    /// `-march=x86-64-v3`: the level 2, AVX, AVX2, FMA, F16C, BMI, BMI2,
    /// LZCNT, MOVBE and XSAVE.
    pub const X86_64_V3: Features =
        Features(Features::X86_64_V2.0 | 32 | 64 | 128 | 1 << 8 | 1 << 12 | 1 << 13 | 1 << 14 | 1 << 15 | 1 << 21);

    /// Not an extension: the registers of SSE, and on AArch64 those of
    /// floats and vectors (`-mgeneral-regs-only`), are left alone, as a kernel
    /// needs, which does not save those of the programs it interrupts
    /// (`-mno-sse`, `-mgeneral-regs-only`, `-msoft-float`; `-sse` or
    /// `+soft-float` among the `"target-features"` of LLVM IR). The loops are
    /// not vectorized, a function with variable arguments keeps those of the
    /// integer registers alone, and one that computes a float or a vector is
    /// an error ([`refuse_floats`]).
    pub const NO_SSE: Features = Features(1 << 61);

    /// Not an extension either: code of i686 for a processor in its mode of
    /// 16 bits (`-m16`), which starts the machine. Without the registers of
    /// SSE.
    pub const HALF: Features = Features(1 << 60);

    /// Not an extension either: code for AArch64 whose accesses are each
    /// aligned on their size (`-mstrict-align`), as the memory wants them
    /// before a kernel has said what kind it is of.
    pub const ALIGNED: Features = Features(1 << 59);

    /// Not an extension either: a division whose divisor is 0, or that
    /// overflows, gives what the instruction of the processor gives, where
    /// this one does not stop the program. The IR stops it; C leaves both
    /// undefined, and the compilers of C test nothing on AArch64, RISC-V and
    /// POWER, whose kernels and libraries divide by 0 at times and go on.
    pub const FREE_DIVISIONS: Features = Features(1 << 58);

    /// The extensions of the registers of SSE: one of them named after
    /// [`Features::NO_SSE`] gives these back.
    const OF_SSE: u64 = Features::X86_64_V3.0
        & !(Features::POPCNT.0
            | Features::CRC32.0
            | Features::BMI.0
            | Features::BMI2.0
            | Features::LZCNT.0
            | Features::MOVBE.0
            | Features::XSAVE.0)
        | Features::AES.0
        | Features::PCLMUL.0
        | Features::SHA.0;

    /// Without the registers of SSE, nor the extensions that use them.
    pub fn without_sse(self) -> Features {
        Features(self.0 & !Features::OF_SSE | Features::NO_SSE.0)
    }

    /// For the mode of 16 bits ([`Features::HALF`]).
    pub fn with_half(self) -> Features {
        Features(self.0 | Features::HALF.0)
    }

    /// With aligned accesses alone ([`Features::ALIGNED`]).
    pub fn aligned(self) -> Features {
        Features(self.0 | Features::ALIGNED.0)
    }

    /// Without tests of the divisors ([`Features::FREE_DIVISIONS`]).
    pub fn with_free_divisions(self) -> Features {
        Features(self.0 | Features::FREE_DIVISIONS.0)
    }

    /// With the registers of SSE.
    fn with_sse(self) -> Features {
        Features(self.0 & !Features::NO_SSE.0)
    }

    /// Whether every extension of `f` is there.
    pub fn has(self, f: Features) -> bool {
        self.0 & f.0 == f.0
    }

    /// With `f` and what it implies (AVX2 and FMA imply AVX, which
    /// implies SSE4.2, then SSE4.1, SSSE3 and SSE3). AVX comes with XSAVE
    /// the first time, though it does not need it.
    pub fn with(self, f: Features) -> Features {
        let out = self.and(f);
        if out.has(Features::AVX) && !self.has(Features::AVX) { Features(out.0 | Features::XSAVE.0) } else { out }
    }

    /// With `f` and what it needs alone.
    fn and(self, f: Features) -> Features {
        let base = if f.0 & Features::OF_SSE != 0 { self.with_sse() } else { self };
        let mut out = Features(base.0 | f.0);
        loop {
            let more = KNOWN.iter().filter(|k| out.has(k.1)).fold(out.0, |m, k| m | k.3.0);
            let more = more | out.implied_aarch64();
            if more == out.0 {
                return out;
            }
            out = Features(more);
        }
    }

    /// Without `f` and what needs it (no SSE4.1: no SSE4.2, AVX, AVX2).
    pub fn without(self, f: Features) -> Features {
        let mut out = Features(self.0 & !f.0);
        loop {
            let fewer = KNOWN.iter().filter(|k| out.has(k.1) && !out.has(k.3)).fold(out.0, |m, k| m & !k.1.0);
            if fewer == out.0 {
                return out;
            }
            out = Features(fewer);
        }
    }

    /// Both: the extensions every one of two processors has, without the
    /// registers of SSE where one is without.
    pub fn common(self, other: Features) -> Features {
        Features(self.0 & other.0 | (self.0 | other.0) & (Features::NO_SSE.0 | Features::HALF.0 | Features::ALIGNED.0))
    }

    /// An extension by its name in LLVM and clang (`sse4.1`, `avx2`).
    pub fn named(name: &str) -> Option<Features> {
        KNOWN.iter().find(|k| k.0 == name).map(|k| k.1)
    }

    /// What a processor named by `-march=` or `"target-cpu"` has, if RYVEX
    /// knows it.
    pub fn of_cpu(name: &str) -> Option<Features> {
        CPUS.iter().find(|(names, _)| names.contains(&name)).map(|&(_, f)| f)
    }

    /// `features` (the `"target-features"` of LLVM: `+sse4.1,+avx,-avx2...`)
    /// applied in their order to `base`; the extensions RYVEX does not use
    /// are passed over.
    pub fn apply_llvm(self, features: &str) -> Features {
        features.split(',').map(str::trim).fold(self, |f, part| {
            let (plus, name) = match part.split_at_checked(1) {
                Some(("+", name)) => (true, name),
                Some(("-", name)) => (false, name),
                _ => return f,
            };
            match Features::named(name) {
                None if matches!((plus, name), (false, "sse" | "sse2") | (true, "soft-float")) => f.without_sse(),
                None if matches!(name, "sse" | "sse2") => f.with_sse(),
                Some(x) if plus => f.and(x),
                Some(x) => f.without(x),
                None => f,
            }
        })
    }

    /// What the processor that runs this program has, read by `cpuid`
    /// (through the standard library, which also checks that the system
    /// saves the registers of AVX); `None` on another architecture.
    pub fn native() -> Option<Features> {
        #[cfg(target_arch = "x86_64")]
        {
            let mut f = Features::BASELINE;
            let found = [
                (std::arch::is_x86_feature_detected!("sse3"), Features::SSE3),
                (std::arch::is_x86_feature_detected!("ssse3"), Features::SSSE3),
                (std::arch::is_x86_feature_detected!("sse4.1"), Features::SSE4_1),
                (std::arch::is_x86_feature_detected!("sse4.2"), Features::SSE4_2),
                (std::arch::is_x86_feature_detected!("popcnt"), Features::POPCNT),
                (std::arch::is_x86_feature_detected!("avx"), Features::AVX),
                (std::arch::is_x86_feature_detected!("avx2"), Features::AVX2),
                (std::arch::is_x86_feature_detected!("fma"), Features::FMA),
                (std::arch::is_x86_feature_detected!("f16c"), Features::F16C),
                (std::arch::is_x86_feature_detected!("aes"), Features::AES),
                (std::arch::is_x86_feature_detected!("pclmulqdq"), Features::PCLMUL),
                (std::arch::is_x86_feature_detected!("sha"), Features::SHA),
                (std::arch::is_x86_feature_detected!("bmi1"), Features::BMI),
                (std::arch::is_x86_feature_detected!("bmi2"), Features::BMI2),
                (std::arch::is_x86_feature_detected!("lzcnt"), Features::LZCNT),
                (std::arch::is_x86_feature_detected!("movbe"), Features::MOVBE),
                (std::arch::is_x86_feature_detected!("rdrand"), Features::RDRND),
                (std::arch::is_x86_feature_detected!("rdseed"), Features::RDSEED),
                (std::arch::is_x86_feature_detected!("adx"), Features::ADX),
                (std::arch::is_x86_feature_detected!("xsave"), Features::XSAVE),
                // (The system must allow `rdfsbase` too, which the standard
                // library does not say: FSGSBASE is left out.)
                (std::arch::is_x86_feature_detected!("sse4.2"), Features::CRC32),
            ];
            for (has, x) in found {
                if has {
                    f = Features(f.0 | x.0);
                }
            }
            // An extension whose prerequisites are missing is not used.
            Some(KNOWN.iter().fold(f, |f, k| if f.has(k.3) { f } else { f.without(k.1) }))
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            None
        }
    }

    /// The extensions of a function with the attribute `target` of GCC and
    /// clang on x86, whose text is `text` (`"avx2,no-fma"`,
    /// `"arch=haswell"`), in a build for `self`: those named are added or
    /// taken away in their order, after what the last `arch=` has, which
    /// takes the place of the processor of the build. An extension the
    /// others know and RYVEX does not use changes nothing: a function that
    /// may use it need not.
    pub fn attribute(self, text: &str) -> Result<Features, String> {
        let parts: Vec<&str> = text.split(',').map(str::trim).collect();
        let mut f = self;
        if let Some(name) = parts.iter().rev().find_map(|p| p.strip_prefix("arch=")) {
            f = Features::of_cpu(name).ok_or_else(|| format!("the processor {name:?} is not known"))?;
            if self.has(Features::HALF) {
                f = Features(f.0 | Features::HALF.0).without_sse();
            }
        }
        for part in parts {
            if part.starts_with("arch=") || part.starts_with("tune=") {
                continue;
            }
            if part == "default" {
                return Err("several versions of a function (\"default\") are not supported".into());
            }
            let (on, name) = match part.strip_prefix("no-") {
                Some(name) => (false, name),
                None => (true, part),
            };
            let named = match name {
                "sse4" if on => Some(Features::SSE4_2),
                // No SSE4: neither SSE4.1 nor SSE4.2.
                "sse4" => Some(Features::SSE4_1),
                "abm" => Some(Features(Features::LZCNT.0 | Features::POPCNT.0)),
                "bmi1" => Some(Features::BMI),
                "rdrand" => Some(Features::RDRND),
                // They are more than it, of which RYVEX has no function.
                "xsavec" | "xsaveopt" | "xsaves" if on => Some(Features::XSAVE),
                _ => Features::named(name),
            };
            if let Some(x) = named {
                f = if on { f.with(x) } else { f.without(x) };
            } else if !on && matches!(name, "sse" | "sse2") || on && name == "general-regs-only" {
                f = f.without_sse();
            } else if name.starts_with("avx512") {
                // It implies these, whose vectors of 32 bytes change what
                // calls pass.
                if on {
                    f = f.with(Features(Features::AVX2.0 | Features::FMA.0 | Features::F16C.0));
                }
            } else if !UNUSED.contains(&name) {
                return Err(format!("{part:?} is not an extension of x86 that RYVEX knows"));
            }
        }
        Ok(f)
    }

    /// The macros clang defines for these extensions (`__SSE4_1__`...).
    pub fn macros(self) -> Vec<&'static str> {
        KNOWN.iter().filter(|k| self.has(k.1)).map(|k| k.2).collect()
    }

    /// Their names, separated by commas (`sse3,ssse3,sse4.1`; `+crc,+aes`
    /// for those of AArch64, `no-c` for what one of RISC-V lacks);
    /// `baseline` for none.
    pub fn names(self) -> String {
        if self == Features::BASELINE {
            return "baseline".into();
        }
        let x86 = KNOWN.iter().filter(|k| self.has(k.1)).map(|k| k.0.to_string());
        let riscv = Features::RISCV.iter().filter(|k| self.has(k.1)).map(|k| k.0.to_string());
        let without = self.has(Features::NO_SSE).then(|| NO_SSE.to_string());
        let half = self.has(Features::HALF).then(|| HALF.to_string());
        let aligned = self.has(Features::ALIGNED).then(|| ALIGNED.to_string());
        let free = self.has(Features::FREE_DIVISIONS).then(|| FREE_DIVISIONS.to_string());
        x86.chain(self.names_aarch64())
            .chain(riscv)
            .chain(without)
            .chain(half)
            .chain(aligned)
            .chain(free)
            .collect::<Vec<_>>()
            .join(",")
    }

    /// The extensions a list of [`Features::names`] gives (`baseline`, or
    /// names separated by commas).
    pub fn parse_names(s: &str) -> Option<Features> {
        if s == "baseline" {
            return Some(Features::BASELINE);
        }
        s.split(',').try_fold(Features::BASELINE, |f, name| {
            if name == NO_SSE {
                return Some(f.without_sse());
            }
            if name == ALIGNED {
                return Some(f.aligned());
            }
            if name == FREE_DIVISIONS {
                return Some(f.with_free_divisions());
            }
            if name == HALF {
                return Some(Features(f.0 | Features::HALF.0));
            }
            Some(f.and(match name.strip_prefix('+') {
                Some(name) => Features::named_aarch64(name)?,
                None => match Features::RISCV.iter().find(|k| k.0 == name) {
                    Some(k) => k.1,
                    None => Features::named(name)?,
                },
            }))
        })
    }

    /// Bytes for the keys of the code kept: none for the baseline, the code
    /// of every build before this option.
    pub fn key(self) -> Vec<u8> {
        match self.0 {
            0 => vec![],
            n if n >> 32 == 0 => (n as u32).to_le_bytes().to_vec(),
            n => n.to_le_bytes().to_vec(),
        }
    }

    /// Reads an option of clang about the processor (`-march=NAME`,
    /// `-msse4.1`, `-mno-avx`...) given for x86-64 after `self`: the
    /// extensions then, `None` if the option is not one of those, an error
    /// for one RYVEX does not follow. A processor `-march=` names that
    /// RYVEX does not know is taken as the baseline, which every one runs;
    /// `-march=native` is the processor of this machine, read by `cpuid`.
    pub fn option(self, arg: &str) -> Option<Result<Features, String>> {
        if let Some(cpu) = arg.strip_prefix("-march=") {
            if cpu == "native" {
                return Some(Features::native().ok_or_else(|| {
                    "-march=native: this machine is not an x86-64, whose processor RYVEX could read: name the \
                     processor (-march=x86-64-v2, -march=x86-64-v3)"
                        .to_string()
                }));
            }
            return Some(Ok(Features::of_cpu(cpu).unwrap_or(Features::BASELINE)));
        }
        let name = arg.strip_prefix("-m")?;
        let (on, name) = match name.strip_prefix("no-") {
            Some(n) => (false, n),
            None => (true, name),
        };
        Some(match name {
            "sse" | "sse2" if on => Ok(self.with_sse()),
            "mmx" | "fxsr" | "cx8" | "cmov" if on => Ok(self),
            // Those of the x87 are left alone too: what would need them is
            // an error.
            "sse" | "sse2" | "80387" if !on => Ok(self.without_sse()),
            "general-regs-only" | "soft-float" if on => Ok(self.without_sse()),
            "sse4" => Ok(if on { self.with(Features::SSE4_2) } else { self.without(Features::SSE4_1) }),
            // No code of RYVEX uses the registers of MMX.
            "mmx" => Ok(self),
            // The name of GCC for the two.
            "abm" => {
                let abm = Features(Features::LZCNT.0 | Features::POPCNT.0);
                Ok(if on { self.with(abm) } else { self.without(abm) })
            }
            _ => {
                let x = Features::named(name)?;
                Ok(if on { self.with(x) } else { self.without(x) })
            }
        })
    }
}

/// The name of [`Features::NO_SSE`] in [`Features::names`], those of a
/// function of the IR ([`ryvex_ir::Function::cpu`]) among others.
const NO_SSE: &str = "no-sse";

/// The name of [`Features::ALIGNED`].
const ALIGNED: &str = "strict-align";

/// The name of [`Features::FREE_DIVISIONS`], that of the option of GCC.
const FREE_DIVISIONS: &str = "no-check-zero-division";

/// Whether the code tests the divisors that would not stop the program
/// ([`Features::FREE_DIVISIONS`]).
pub fn checks_divisions() -> bool {
    !current().has(Features::FREE_DIVISIONS)
}

/// That of [`Features::HALF`], as LLVM names it.
const HALF: &str = "16bit-mode";

/// Whether a function computes a float or a vector, or passes one to another:
/// more than to receive one it does not read.
fn computes_floats(f: &ryvex_ir::Function) -> bool {
    let float = |v: ryvex_ir::Value| f.ty(v).is_some_and(|t| t.is_float() || t.is_vector());
    // The functions of the compiler that load all of them.
    let by_registers = |name: &str| {
        name.starts_with("__ryvex_x87")
            || [crate::sysv::CALL, crate::sysv::CALL_YMM, crate::aapcs64::CALL].contains(&name)
    };
    let mut found = f.ret.iter().chain(&f.extra_rets).any(|t| t.is_float() || t.is_vector());
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        let inst = f.inst(v);
        found |= float(v) && !matches!(inst, ryvex_ir::Inst::Param(_))
            || matches!(inst, ryvex_ir::Inst::Call(name, ..) if by_registers(name));
        inst.for_each_arg(|a| found |= float(a));
    }
    found
}

/// With [`Features::NO_SSE`], gives the registers of SSE back to the
/// functions of a module that compute floats ([`ryvex_ir::Function::cpu`]),
/// for a front-end whose libraries have some among the others: those of
/// `core`, which a kernel in Rust never calls.
pub fn floats_with_sse(m: &mut ryvex_ir::Module) {
    let now = current();
    if now.has(Features::NO_SSE) {
        for f in m.functions.iter_mut().filter(|f| computes_floats(f)) {
            f.cpu = Some(now.with_sse().names());
        }
    }
}

/// With [`Features::NO_SSE`], an error for a function that computes a float
/// or a vector, or passes one to another: its code would be in the registers
/// it may not use. The function without the parameters in them that it does
/// not read: those of any call, where its arguments are variable.
pub fn refuse_floats(f: &ryvex_ir::Function) -> crate::Result<Cow<'_, ryvex_ir::Function>> {
    if !current().has(Features::NO_SSE) {
        return Ok(Cow::Borrowed(f));
    }
    if computes_floats(f) {
        return Err(crate::Error(format!(
            "@{} computes a float or a vector, in the vector registers that its options exclude (-mno-sse, \
             -mgeneral-regs-only)",
            f.name
        )));
    }
    let float = |v: ryvex_ir::Value| f.ty(v).is_some_and(|t| t.is_float() || t.is_vector());
    if !f.params.iter().any(|t| t.is_float() || t.is_vector()) {
        return Ok(Cow::Borrowed(f));
    }
    let mut without = f.clone();
    for b in &mut without.blocks {
        b.insts.retain(|&v| !float(v));
    }
    Ok(Cow::Owned(without))
}

thread_local! {
    static CURRENT: Cell<Features> = const { Cell::new(Features::BASELINE) };
}

/// What the processor of the code compiled on this thread has: the
/// baseline unless [`with`] says otherwise.
pub fn current() -> Features {
    CURRENT.with(Cell::get)
}

/// Runs `body` with `features` for the code compiled on this thread.
pub fn with<R>(features: Features, body: impl FnOnce() -> R) -> R {
    let _scope = scoped(features);
    body()
}

/// `features` for the code compiled on this thread until the value
/// returned is dropped, when those of before come back.
#[must_use]
pub fn scoped(features: Features) -> Scope {
    Scope(CURRENT.with(|c| c.replace(features)))
}

/// The extensions a function of the IR has of its own
/// ([`ryvex_ir::Function::cpu`], the attribute `target` of C), for the code
/// compiled on this thread until the value returned is dropped; nothing for
/// a function that has those of the build.
pub fn of_function(f: &ryvex_ir::Function) -> crate::Result<Option<Scope>> {
    let Some(names) = &f.cpu else { return Ok(None) };
    let own = Features::parse_names(names)
        .ok_or_else(|| crate::Error(format!("@{}: the extensions {names:?} are not known", f.name)))?;
    Ok(Some(scoped(own)))
}

/// What [`scoped`] gives: the extensions to restore.
pub struct Scope(Features);

impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|c| c.set(self.0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extensions_imply_others() {
        let avx2 = Features::BASELINE.with(Features::AVX2);
        let v3 = "avx2,fma,f16c,bmi,bmi2,lzcnt,movbe".split(',');
        assert_eq!(v3.fold(avx2, |f, x| f.with(Features::named(x).unwrap())), Features::X86_64_V3);
        assert!(!avx2.has(Features::FMA));
        assert_eq!(
            Features::BASELINE.with(Features::FMA).names(),
            "sse3,ssse3,sse4.1,sse4.2,popcnt,avx,fma,crc32,xsave"
        );
        assert!(!Features::X86_64_V3.without(Features::AVX).has(Features::FMA));
        assert_eq!(Features::BASELINE.with(Features::SSE4_2), Features::X86_64_V2);
        assert_eq!(
            Features::X86_64_V3.without(Features::SSE4_1).names(),
            "sse3,ssse3,popcnt,bmi,bmi2,lzcnt,movbe,crc32,xsave"
        );
        assert_eq!(Features::BASELINE.with(Features::SSE4_1).names(), "sse3,ssse3,sse4.1");
        assert_eq!(Features::BASELINE.names(), "baseline");
        assert_eq!(Features::parse_names("sse3,ssse3,sse4.1"), Some(Features::BASELINE.with(Features::SSE4_1)));
        let avx = Features::BASELINE.with(Features::AVX);
        assert!(avx.has(Features::XSAVE) && avx.without(Features::AVX).has(Features::XSAVE));
        let alone = avx.without(Features::XSAVE);
        assert!(alone.has(Features::AVX) && !alone.with(Features::AVX2).has(Features::XSAVE));
        assert_eq!(Features::parse_names(&alone.names()), Some(alone));
        assert_eq!(Features::parse_names(&avx.names()), Some(avx));
        assert_eq!(Features::parse_names("baseline"), Some(Features::BASELINE));
        assert_eq!(Features::parse_names("avx512f"), None);
        assert!(Features::BASELINE.key().is_empty());
        assert!(!avx2.key().is_empty());
        assert_ne!(avx2.key(), Features::X86_64_V3.key());
    }

    #[test]
    fn llvm_features_and_processors() {
        let clang =
            "+avx,+avx2,+bmi,+cmov,+crc32,+cx8,+fma,+popcnt,+sse,+sse2,+sse3,+sse4.1,+sse4.2,+ssse3,+x87,+xsave";
        let bmi_fma = Features::BASELINE.with(Features::AVX2).with(Features::BMI).with(Features::FMA);
        assert_eq!(Features::BASELINE.apply_llvm(clang), bmi_fma);
        assert_eq!(Features::BASELINE.apply_llvm("+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"), Features::BASELINE);
        assert_eq!(bmi_fma.apply_llvm("-avx,-bmi,-xsave"), Features::X86_64_V2);
        assert_eq!(bmi_fma.apply_llvm("-fma,-bmi"), Features::BASELINE.with(Features::AVX2));
        assert_eq!(Features::BASELINE.apply_llvm("+avx2,+xsave"), Features::BASELINE.with(Features::AVX2));
        let of = |name| Features::of_cpu(name).unwrap();
        assert!(of("bdver2").has(Features::FMA) && !of("bdver2").has(Features::AVX2));
        assert!(of("haswell").has(Features::X86_64_V3) && !of("haswell").has(Features::AES));
        assert!(of("skylake").has(Features::AES) && !of("skylake").has(Features::SHA));
        assert_eq!(Features::of_cpu("x86-64-v2"), Some(Features::X86_64_V2));
        assert_eq!(Features::of_cpu("pentium4"), None);
    }

    #[test]
    fn options_of_clang() {
        let b = Features::BASELINE;
        assert_eq!(b.option("-msse4.1"), Some(Ok(b.with(Features::SSE4_1))));
        let sse41 = b.with(Features::SSE4_1).with(Features::POPCNT);
        let without = sse41.with(Features::CRC32).with(Features::XSAVE);
        assert_eq!(b.option("-mavx").unwrap().unwrap().option("-mno-sse4.2"), Some(Ok(without)));
        assert_eq!(b.option("-msse4"), Some(Ok(Features::X86_64_V2)));
        assert_eq!(b.option("-march=x86-64-v3"), Some(Ok(Features::X86_64_V3)));
        assert!(!b.option("-mavx2").unwrap().unwrap().has(Features::FMA));
        assert_eq!(b.option("-mfma"), Some(Ok(b.with(Features::FMA))));
        assert_eq!(b.with(Features::AVX2).with(Features::FMA).option("-mno-fma"), Some(Ok(b.with(Features::AVX2))));
        assert_eq!(b.option("-march=pentium4"), Some(Ok(b)));
        assert_eq!(b.option("-msse2"), Some(Ok(b)));
        assert_eq!(b.option("-mno-mmx"), Some(Ok(b)));
        assert_eq!(b.option("-mabm"), Some(Ok(b.with(Features::LZCNT).with(Features::POPCNT))));
        let without = b.option("-mno-sse2").unwrap().unwrap();
        assert_eq!(without, Features::NO_SSE);
        assert_eq!(b.with(Features::AVX2).with(Features::POPCNT).without_sse().names(), "popcnt,crc32,xsave,no-sse");
        assert_eq!(Features::parse_names("popcnt,no-sse"), Some(Features(Features::POPCNT.0 | Features::NO_SSE.0)));
        assert_eq!(without.with(Features::AVX), b.with(Features::AVX));
        assert_eq!(without.option("-mpopcnt").unwrap().unwrap().names(), "popcnt,no-sse");
        assert_eq!(b.apply_llvm("+popcnt,-sse,-sse2,+soft-float").names(), "popcnt,no-sse");
        assert_eq!(b.common(without), without);
        assert_eq!(b.option("-mavx512f"), None);
        assert_eq!(b.option("-m64"), None);
        assert_eq!(
            b.with(Features::AVX).macros(),
            ["__SSE3__", "__SSSE3__", "__SSE4_1__", "__SSE4_2__", "__POPCNT__", "__AVX__", "__CRC32__", "__XSAVE__"]
        );
    }

    #[test]
    fn the_attribute_target() {
        let b = Features::BASELINE;
        assert_eq!(b.attribute("avx2"), Ok(b.with(Features::AVX2)));
        assert_eq!(b.attribute("sse4.2, pclmul"), Ok(Features::X86_64_V2.with(Features::PCLMUL)));
        assert_eq!(
            Features::X86_64_V3.attribute("arch=x86-64-v2,no-popcnt"),
            Ok(Features::X86_64_V2.without(Features::POPCNT))
        );
        assert_eq!(b.attribute("tune=haswell,sse2"), Ok(b));
        assert_eq!(
            b.attribute("avx,no-sse2"),
            Ok(Features(Features::NO_SSE.0 | b.with(Features::AVX).0 & !Features::OF_SSE))
        );
        assert_eq!(b.attribute("general-regs-only"), Ok(Features::NO_SSE));
        assert!(b.attribute("avx512f").unwrap().has(Features::AVX2));
        for refused in ["default", "arch=pentium9", ""] {
            assert!(b.attribute(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn the_processor_is_per_thread() {
        assert_eq!(current(), Features::BASELINE);
        with(Features::X86_64_V2, || {
            assert_eq!(current(), Features::X86_64_V2);
            std::thread::spawn(|| assert_eq!(current(), Features::BASELINE)).join().unwrap();
        });
        assert_eq!(current(), Features::BASELINE);
    }
}
