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
//! What a processor has is per thread ([`with`], [`scoped`]), as the layout
//! of the code ([`crate::layout`]) and its position ([`crate::pic`]) are;
//! [`Features::key`] is part of the key of the code kept by an incremental
//! build ([`crate::reuse`]): nothing for the baseline, whose keys stay those
//! of before.

use std::cell::Cell;

/// Extensions of x86-64 beyond SSE2.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Features(u16);

/// The extensions RYVEX knows: their names in LLVM and in the options of
/// clang (`-msse4.1`), the macro clang defines for each, the extensions
/// each implies (as LLVM has them).
const KNOWN: [(&str, Features, &str, Features); 8] = [
    ("sse3", Features::SSE3, "__SSE3__", Features(0)),
    ("ssse3", Features::SSSE3, "__SSSE3__", Features::SSE3),
    ("sse4.1", Features::SSE4_1, "__SSE4_1__", Features::SSSE3),
    ("sse4.2", Features::SSE4_2, "__SSE4_2__", Features(Features::SSE4_1.0 | Features::POPCNT.0)),
    ("popcnt", Features::POPCNT, "__POPCNT__", Features(0)),
    ("avx", Features::AVX, "__AVX__", Features::SSE4_2),
    ("avx2", Features::AVX2, "__AVX2__", Features::AVX),
    ("fma", Features::FMA, "__FMA__", Features::AVX),
];

/// The processors named by `-march=` and `"target-cpu"` whose extensions
/// RYVEX uses, and their level: the generic levels of x86-64 (v4 has
/// AVX-512 too, which RYVEX does not use) and the processors of Intel and
/// AMD of each.
const CPUS: [(&[&str], Features); 7] = [
    (&["x86-64", "generic", "k8", "k8-sse3", "opteron", "athlon64", "athlon-fx", "nocona"], Features(0)),
    (&["core2"], Features(Features::SSE3.0 | Features::SSSE3.0)),
    (&["penryn"], Features(Features::SSE3.0 | Features::SSSE3.0 | Features::SSE4_1.0)),
    (
        &["x86-64-v2", "nehalem", "corei7", "westmere", "silvermont", "slm", "goldmont", "goldmont-plus", "tremont"],
        Features::X86_64_V2,
    ),
    (
        &["sandybridge", "corei7-avx", "ivybridge", "core-avx-i", "btver2", "bdver1"],
        Features(Features::X86_64_V2.0 | Features::AVX.0),
    ),
    (&["bdver2", "bdver3"], Features(Features::X86_64_V2.0 | Features::AVX.0 | Features::FMA.0)),
    (
        &[
            "x86-64-v3",
            "x86-64-v4",
            "haswell",
            "core-avx2",
            "broadwell",
            "skylake",
            "skylake-avx512",
            "skx",
            "cascadelake",
            "cooperlake",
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
            "knl",
            "knm",
            "bdver4",
            "znver1",
            "znver2",
            "znver3",
            "znver4",
            "znver5",
        ],
        Features::X86_64_V3,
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
    /// `-march=x86-64-v2`: SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT.
    pub const X86_64_V2: Features = Features(1 | 2 | 4 | 8 | 16);
    /// `-march=x86-64-v3`: the level 2, AVX, AVX2 and FMA.
    pub const X86_64_V3: Features = Features(1 | 2 | 4 | 8 | 16 | 32 | 64 | 128);

    /// Whether every extension of `f` is there.
    pub fn has(self, f: Features) -> bool {
        self.0 & f.0 == f.0
    }

    /// With `f` and what it implies (AVX2 and FMA imply AVX, which
    /// implies SSE4.2, then SSE4.1, SSSE3 and SSE3).
    pub fn with(self, f: Features) -> Features {
        let mut out = Features(self.0 | f.0);
        loop {
            let more = KNOWN.iter().filter(|k| out.has(k.1)).fold(out.0, |m, k| m | k.3.0);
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

    /// Both: the extensions every one of two processors has.
    pub fn common(self, other: Features) -> Features {
        Features(self.0 & other.0)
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
                Some(x) if plus => f.with(x),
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

    /// The macros clang defines for these extensions (`__SSE4_1__`...).
    pub fn macros(self) -> Vec<&'static str> {
        KNOWN.iter().filter(|k| self.has(k.1)).map(|k| k.2).collect()
    }

    /// Their names, separated by commas (`sse3,ssse3,sse4.1`); `baseline`
    /// for none.
    pub fn names(self) -> String {
        if self == Features::BASELINE {
            return "baseline".into();
        }
        KNOWN.iter().filter(|k| self.has(k.1)).map(|k| k.0).collect::<Vec<_>>().join(",")
    }

    /// The extensions a list of [`Features::names`] gives (`baseline`, or
    /// names separated by commas).
    pub fn parse_names(s: &str) -> Option<Features> {
        if s == "baseline" {
            return Some(Features::BASELINE);
        }
        s.split(',').try_fold(Features::BASELINE, |f, name| Some(f.with(Features::named(name)?)))
    }

    /// Bytes for the keys of the code kept: none for the baseline, the code
    /// of every build before this option.
    pub fn key(self) -> Vec<u8> {
        if self == Features::BASELINE { vec![] } else { self.0.to_le_bytes().to_vec() }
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
            "sse" | "sse2" | "mmx" | "fxsr" | "cx8" | "cmov" if on => Ok(self),
            "sse" | "sse2" => Err(format!("{arg}: RYVEX computes the floats of x86-64 in SSE2")),
            "sse4" => Ok(if on { self.with(Features::SSE4_2) } else { self.without(Features::SSE4_1) }),
            _ => {
                let x = Features::named(name)?;
                Ok(if on { self.with(x) } else { self.without(x) })
            }
        })
    }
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
        assert_eq!(avx2.with(Features::FMA), Features::X86_64_V3);
        assert!(!avx2.has(Features::FMA));
        assert_eq!(Features::BASELINE.with(Features::FMA).names(), "sse3,ssse3,sse4.1,sse4.2,popcnt,avx,fma");
        assert!(!Features::X86_64_V3.without(Features::AVX).has(Features::FMA));
        assert_eq!(Features::BASELINE.with(Features::SSE4_2), Features::X86_64_V2);
        assert_eq!(Features::X86_64_V3.without(Features::SSE4_1).names(), "sse3,ssse3,popcnt");
        assert_eq!(Features::BASELINE.with(Features::SSE4_1).names(), "sse3,ssse3,sse4.1");
        assert_eq!(Features::BASELINE.names(), "baseline");
        assert_eq!(Features::parse_names("sse3,ssse3,sse4.1"), Some(Features::BASELINE.with(Features::SSE4_1)));
        assert_eq!(Features::parse_names("baseline"), Some(Features::BASELINE));
        assert_eq!(Features::parse_names("avx512f"), None);
        assert!(Features::BASELINE.key().is_empty());
        assert!(!avx2.key().is_empty());
        assert_ne!(avx2.key(), Features::X86_64_V3.key());
    }

    #[test]
    fn llvm_features_and_processors() {
        let clang = "+avx,+avx2,+bmi,+cmov,+crc32,+cx8,+fma,+popcnt,+sse,+sse2,+sse3,+sse4.1,+sse4.2,+ssse3,+x87";
        assert_eq!(Features::BASELINE.apply_llvm(clang), Features::X86_64_V3);
        assert_eq!(Features::BASELINE.apply_llvm("+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"), Features::BASELINE);
        assert_eq!(Features::X86_64_V3.apply_llvm("-avx"), Features::X86_64_V2);
        assert_eq!(Features::X86_64_V3.apply_llvm("-fma"), Features::BASELINE.with(Features::AVX2));
        assert_eq!(Features::BASELINE.apply_llvm("+avx2"), Features::BASELINE.with(Features::AVX2));
        assert_eq!(Features::of_cpu("bdver2"), Some(Features::X86_64_V2.with(Features::FMA)));
        assert_eq!(Features::of_cpu("haswell"), Some(Features::X86_64_V3));
        assert_eq!(Features::of_cpu("x86-64-v2"), Some(Features::X86_64_V2));
        assert_eq!(Features::of_cpu("pentium4"), None);
    }

    #[test]
    fn options_of_clang() {
        let b = Features::BASELINE;
        assert_eq!(b.option("-msse4.1"), Some(Ok(b.with(Features::SSE4_1))));
        let sse41 = b.with(Features::SSE4_1).with(Features::POPCNT);
        assert_eq!(b.option("-mavx").unwrap().unwrap().option("-mno-sse4.2"), Some(Ok(sse41)));
        assert_eq!(b.option("-msse4"), Some(Ok(Features::X86_64_V2)));
        assert_eq!(b.option("-march=x86-64-v3"), Some(Ok(Features::X86_64_V3)));
        assert_eq!(b.option("-march=haswell"), Some(Ok(Features::X86_64_V3)));
        assert!(!b.option("-mavx2").unwrap().unwrap().has(Features::FMA));
        assert_eq!(b.option("-mfma"), Some(Ok(b.with(Features::FMA))));
        assert_eq!(Features::X86_64_V3.option("-mno-fma"), Some(Ok(b.with(Features::AVX2))));
        assert_eq!(b.option("-march=pentium4"), Some(Ok(b)));
        assert_eq!(b.option("-msse2"), Some(Ok(b)));
        assert!(b.option("-mno-sse2").unwrap().is_err());
        assert_eq!(b.option("-mavx512f"), None);
        assert_eq!(b.option("-m64"), None);
        assert_eq!(
            b.with(Features::AVX).macros(),
            ["__SSE3__", "__SSSE3__", "__SSE4_1__", "__SSE4_2__", "__POPCNT__", "__AVX__"]
        );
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
