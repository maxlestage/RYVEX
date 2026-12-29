//! The extensions of AArch64 beyond ARMv8.0, whose instructions the backend
//! never chooses by itself: those of the functions of `<arm_neon.h>` and
//! `<arm_acle.h>` that need one, and the macros that announce them.
//!
//! `-march=armv8.2-a+crypto`, `-mcpu=cortex-a72+nocrc` and the attribute
//! `target("+crc")` name them as GCC and clang do. Floats and NEON are in
//! every AArch64 RYVEX compiles for.

use super::Features;

/// The extensions: their names after a `+`, the macros of the ACLE (the C
/// extensions of Arm) for each, those each implies.
const KNOWN: [(&str, Features, &[&str], Features); 13] = [
    ("crc", Features::CRC, &["__ARM_FEATURE_CRC32"], Features(0)),
    ("aes", Features::A64_AES, &["__ARM_FEATURE_AES"], Features(0)),
    ("sha2", Features::SHA2, &["__ARM_FEATURE_SHA2"], Features(0)),
    ("sha3", Features::SHA3, &["__ARM_FEATURE_SHA3", "__ARM_FEATURE_SHA512"], Features::SHA2),
    ("lse", Features::LSE, &["__ARM_FEATURE_ATOMICS"], Features(0)),
    ("rdm", Features::RDM, &["__ARM_FEATURE_QRDMX"], Features(0)),
    ("fcma", Features::FCMA, &["__ARM_FEATURE_COMPLEX"], Features(0)),
    ("jscvt", Features::JSCVT, &["__ARM_FEATURE_JCVT"], Features(0)),
    ("dotprod", Features::DOTPROD, &["__ARM_FEATURE_DOTPROD"], Features(0)),
    ("frint", Features::FRINT, &["__ARM_FEATURE_FRINT"], Features(0)),
    ("i8mm", Features::I8MM, &["__ARM_FEATURE_MATMUL_INT8"], Features(0)),
    (
        "fp16",
        Features::FP16,
        &["__ARM_FEATURE_FP16_SCALAR_ARITHMETIC", "__ARM_FEATURE_FP16_VECTOR_ARITHMETIC"],
        Features(0),
    ),
    // The version 9 of the architecture, for `__ARM_ARCH`.
    ("v9", Features::V9, &[], Features(0)),
];

/// Extensions that programs name and RYVEX has no function for: they change
/// nothing, and their macros are not defined.
const UNUSED: [&str; 60] = [
    "fp",
    "simd",
    "bf16",
    "sve",
    "sve2",
    "sve2p1",
    "sve2-aes",
    "sve2-sha3",
    "sve2-sm4",
    "sve2-bitperm",
    "sve-aes",
    "sve-sha3",
    "sve-sm4",
    "sve-bitperm",
    "sve-b16b16",
    "f32mm",
    "f64mm",
    "sme",
    "sme2",
    "sme2p1",
    "sme-f64f64",
    "sme-i16i64",
    "sme-f16f16",
    "sme-b16b16",
    "sme-fa64",
    "sm4",
    "rcpc",
    "rcpc2",
    "rcpc3",
    "ssbs",
    "sb",
    "bti",
    "dit",
    "dpb",
    "dpb2",
    "predres",
    "predres2",
    "profile",
    "ras",
    "rasv2",
    "rng",
    "memtag",
    "tme",
    "ls64",
    "flagm",
    "flagm2",
    "pauth",
    "pauth-lr",
    "mops",
    "hbc",
    "cssc",
    "lse128",
    "d128",
    "the",
    "gcs",
    "ite",
    "wfxt",
    "faminmax",
    "fp8",
    "lut",
];

/// What each version of the architecture adds.
const V8_1: u64 = Features::CRC.0 | Features::LSE.0 | Features::RDM.0;
const V8_3: u64 = V8_1 | Features::FCMA.0 | Features::JSCVT.0;
const V8_4: u64 = V8_3 | Features::DOTPROD.0;
const V8_5: u64 = V8_4 | Features::FRINT.0;
const V8_6: u64 = V8_5 | Features::I8MM.0;

/// ARMv9 has the operations on floats of 16 bits.
const V9: u64 = Features::V9.0 | Features::FP16.0;

const CRYPTO: u64 = Features::A64_AES.0 | Features::SHA2.0;
/// Those of the processors of [`CPUS`] that have the same.
const CORTEX_A53: u64 = Features::CRC.0 | CRYPTO;
const CORTEX_A76: u64 = V8_1 | CRYPTO | Features::DOTPROD.0 | Features::FP16.0;
const APPLE_A12: u64 = V8_3 | CRYPTO | Features::FP16.0;
const APPLE_M1: u64 = V8_4 | CRYPTO | Features::SHA3.0 | Features::FP16.0;
const APPLE_M2: u64 = APPLE_M1 | V8_6;
const NEOVERSE_V1: u64 = APPLE_M1 | Features::I8MM.0;
const CORTEX_X2: u64 = V8_6 | V9;

/// The processors `-mcpu=` names, with the extensions clang gives them.
const CPUS: [(&[&str], u64); 14] = [
    (&["generic"], 0),
    (&["apple-a7", "apple-a8", "apple-a9", "cyclone"], CRYPTO),
    (
        &[
            "cortex-a34",
            "cortex-a35",
            "cortex-a53",
            "cortex-a57",
            "cortex-a72",
            "cortex-a73",
            "apple-a10",
            "exynos-m3",
            "falkor",
            "kryo",
            "thunderx",
            "thunderxt81",
            "thunderxt83",
            "thunderxt88",
        ],
        CORTEX_A53,
    ),
    (&["thunderx2t99"], V8_1 | CRYPTO),
    (&["a64fx", "apple-a11", "carmel"], V8_1 | CRYPTO | Features::FP16.0),
    (
        &[
            "cortex-a55",
            "cortex-a65",
            "cortex-a65ae",
            "cortex-a75",
            "cortex-a76",
            "cortex-a76ae",
            "cortex-a77",
            "cortex-a78",
            "cortex-a78ae",
            "cortex-a78c",
            "cortex-x1",
            "cortex-x1c",
            "exynos-m4",
            "exynos-m5",
            "neoverse-e1",
            "neoverse-n1",
            "tsv110",
        ],
        CORTEX_A76,
    ),
    (&["thunderx3t110"], V8_3 | CRYPTO),
    (&["apple-a12", "apple-s4", "apple-s5"], APPLE_A12),
    (&["apple-a13", "apple-a14", "apple-m1", "apple-s6", "apple-s7", "apple-s8"], APPLE_M1),
    (
        &[
            "apple-a15",
            "apple-a16",
            "apple-a17",
            "apple-a18",
            "apple-m2",
            "apple-m3",
            "apple-m4",
            "apple-s9",
            "apple-s10",
            "ampere1",
            "ampere1a",
            "ampere1b",
        ],
        APPLE_M2,
    ),
    (&["oryon-1"], APPLE_M2 & !Features::FP16.0),
    (&["neoverse-v1", "neoverse-512tvb"], NEOVERSE_V1),
    (
        &[
            "cortex-a510",
            "cortex-a520",
            "cortex-a710",
            "cortex-a715",
            "cortex-a720",
            "cortex-a725",
            "cortex-x2",
            "cortex-x3",
            "cortex-x4",
            "cortex-x925",
            "neoverse-n2",
            "neoverse-n3",
            "neoverse-v2",
            "neoverse-v3",
            "cobalt-100",
        ],
        CORTEX_X2,
    ),
    (&["grace", "gb10", "fujitsu-monaka", "olympus"], CORTEX_X2 | APPLE_M2),
];

impl Features {
    pub const CRC: Features = Features(1 << 32);
    /// `aese`, `aesmc`, and `pmull` of 64 bits.
    pub const A64_AES: Features = Features(1 << 33);
    /// SHA-1 and SHA-256.
    pub const SHA2: Features = Features(1 << 34);
    /// SHA-512, `eor3`, `bcax`, `rax1` and `xar`.
    pub const SHA3: Features = Features(1 << 35);
    /// The atomic operations of one instruction.
    pub const LSE: Features = Features(1 << 36);
    /// `sqrdmlah` and `sqrdmlsh`.
    pub const RDM: Features = Features(1 << 37);
    /// The operations on complex numbers.
    pub const FCMA: Features = Features(1 << 38);
    /// `fjcvtzs`.
    pub const JSCVT: Features = Features(1 << 39);
    pub const DOTPROD: Features = Features(1 << 40);
    /// `frint32z` and its family.
    pub const FRINT: Features = Features(1 << 41);
    /// The products of matrices of bytes.
    pub const I8MM: Features = Features(1 << 42);
    /// Operations on floats of 16 bits.
    pub const FP16: Features = Features(1 << 44);
    /// ARMv9.
    pub const V9: Features = Features(1 << 43);

    /// What the code of AArch64 may use when no option says it: nothing
    /// beyond ARMv8.0, but on macOS, whose first processor is the M1.
    pub fn aarch64(os: crate::Os) -> Features {
        if os == crate::Os::Macos { Features(APPLE_M1) } else { Features::BASELINE }
    }

    /// An extension of AArch64 by its name after a `+`.
    pub fn named_aarch64(name: &str) -> Option<Features> {
        KNOWN.iter().find(|k| k.0 == name).map(|k| k.1)
    }

    pub(super) fn implied_aarch64(self) -> u64 {
        KNOWN.iter().filter(|k| self.has(k.1)).fold(0, |m, k| m | k.3.0)
    }

    /// The extensions of AArch64 with those they need gone.
    fn without_aarch64(self, f: Features) -> Features {
        let left = Features(self.0 & !f.0);
        KNOWN.iter().filter(|k| left.has(k.1) && !left.has(k.3)).fold(left, |m, k| Features(m.0 & !k.1.0))
    }

    /// The names of those of AArch64, each after a `+`.
    pub(super) fn names_aarch64(self) -> impl Iterator<Item = String> {
        KNOWN.iter().filter(move |k| self.has(k.1)).map(|k| format!("+{}", k.0))
    }

    /// The macros of the ACLE for the extensions there.
    pub fn macros_aarch64(self) -> Vec<&'static str> {
        let mut out: Vec<&str> = KNOWN.iter().filter(|k| self.has(k.1)).flat_map(|k| k.2.iter().copied()).collect();
        if self.has(Features(CRYPTO)) {
            out.push("__ARM_FEATURE_CRYPTO");
        }
        out
    }

    /// The version of the architecture, for `__ARM_ARCH`.
    pub fn version_aarch64(self) -> u32 {
        if self.has(Features::V9) { 9 } else { 8 }
    }

    /// With the extension `name`, or without it if it starts with `no`.
    /// `later`, the architecture is of ARMv8.4 or later, where `crypto`
    /// is SHA-3 too.
    fn extension(self, name: &str, later: bool) -> Result<Features, String> {
        let (on, plain) = match name.strip_prefix("no-").or(name.strip_prefix("no")) {
            Some(rest) => (false, rest),
            None => (true, name),
        };
        let found = match plain {
            "crypto" => {
                let sha3 = if later || !on { Features::SHA3.0 } else { 0 };
                Some(Features(CRYPTO | sha3))
            }
            "rdma" => Some(Features::RDM),
            "frintts" => Some(Features::FRINT),
            "pmull" => Some(Features::A64_AES),
            "sha1" | "sha256" => Some(Features::SHA2),
            "sha512" => Some(Features::SHA3),
            // Its own functions are not there.
            "fp16fml" if on => Some(Features::FP16),
            "fp16fml" => Some(Features(0)),
            "v9" => None,
            _ => Features::named_aarch64(plain),
        };
        match found {
            Some(f) if on => Ok(self.with(f)),
            Some(f) => Ok(self.without_aarch64(f)),
            None if !on && matches!(plain, "fp" | "simd") => {
                Err(format!("+{name}: RYVEX computes the floats of AArch64 in the registers of NEON"))
            }
            None if UNUSED.contains(&plain) => Ok(self),
            None => Err(format!("{plain:?} is not an extension of AArch64 that RYVEX knows")),
        }
    }

    /// `text` is a name and extensions after it, each after a `+`.
    fn with_extensions(self, extensions: &[&str], later: bool) -> Result<Features, String> {
        extensions.iter().try_fold(self, |f, e| f.extension(e, later))
    }

    /// What `-march=` says: `armv8.2-a+crypto+nolse`.
    pub fn march_aarch64(text: &str, os: crate::Os) -> Result<Features, String> {
        let mut parts = text.split('+');
        let name = parts.next().unwrap_or_default();
        let version = name.strip_prefix("armv").unwrap_or_default();
        let version = version.strip_suffix("-a").or(version.strip_suffix('a')).unwrap_or(version);
        let base = match version {
            "8" | "8.0" => 0,
            "8.1" | "8.2" => V8_1,
            "8.3" => V8_3,
            "8.4" => V8_4,
            "8.5" => V8_5,
            "8.6" | "8.7" | "8.8" | "8.9" => V8_6,
            "9" | "9.0" => V8_5 | V9,
            "9.1" | "9.2" | "9.3" | "9.4" | "9.5" | "9.6" => V8_6 | V9,
            _ if name == "native" => Features::aarch64(os).0,
            _ => return Err(format!("{name:?} is not a version of AArch64 that RYVEX knows (armv8-a to armv9.6-a)")),
        };
        let base = Features(base);
        base.with_extensions(&parts.collect::<Vec<_>>(), base.has(Features::DOTPROD))
    }

    /// What `-mcpu=` says: `cortex-a72+nocrc`. One RYVEX does not know is
    /// taken as ARMv8.0, whose code every one runs.
    pub fn mcpu_aarch64(text: &str, os: crate::Os) -> Result<Features, String> {
        let mut parts = text.split('+');
        let name = parts.next().unwrap_or_default();
        let base = match CPUS.iter().find(|(names, _)| names.contains(&name)) {
            Some(&(_, f)) => Features(f),
            None if name == "native" => Features::aarch64(os),
            None => Features::BASELINE,
        };
        base.with_extensions(&parts.collect::<Vec<_>>(), base.has(Features::DOTPROD))
    }

    /// The extensions of a function with the attribute `target` of GCC and
    /// clang on AArch64, whose text is `text` (`"+crc"`, `"crypto,crc"`,
    /// `"arch=armv8.2-a+dotprod"`, `"cpu=cortex-a72"`), in a build for
    /// `self`.
    pub fn attribute_aarch64(self, text: &str, os: crate::Os) -> Result<Features, String> {
        let mut f = self;
        for part in text.split(',').map(str::trim) {
            if let Some(name) = part.strip_prefix("arch=") {
                f = Features::march_aarch64(name, os)?;
            } else if let Some(name) = part.strip_prefix("cpu=") {
                f = Features::mcpu_aarch64(name, os)?;
            } else if part == "general-regs-only" {
                f = f.without_sse();
            } else if part == "strict-align" {
                f = f.aligned();
            } else if part.starts_with("tune=") || part.starts_with("branch-protection=") {
                // RYVEX writes no landing pads and signs no address.
            } else {
                let names: Vec<&str> = part.strip_prefix('+').unwrap_or(part).split('+').collect();
                f = f.with_extensions(&names, f.has(Features::DOTPROD))?;
            }
        }
        Ok(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Os;

    #[test]
    fn versions_and_extensions() {
        let march = |t: &str| Features::march_aarch64(t, Os::Linux);
        let names = |t: &str| march(t).unwrap().names();
        assert_eq!(names("armv8-a"), "baseline");
        assert_eq!(names("armv8-a+crc"), "+crc");
        assert_eq!(names("armv8-a+crypto"), "+aes,+sha2");
        assert_eq!(names("armv8-a+sha3"), "+sha2,+sha3");
        assert_eq!(names("armv8-a+sha3+nosha2"), "baseline");
        assert_eq!(names("armv8.1-a"), "+crc,+lse,+rdm");
        assert_eq!(names("armv8.2-a+crypto+nolse+bf16"), "+crc,+aes,+sha2,+rdm");
        assert_eq!(names("armv8-a+fp16"), "+fp16");
        assert_eq!(names("armv8-a+fp16fml"), "+fp16");
        assert_eq!(names("armv8-a+nofp16fml"), "baseline");
        assert!(march("armv9-a").unwrap().has(Features::FP16));
        assert_eq!(names("armv8.4-a+crypto"), "+crc,+aes,+sha2,+sha3,+lse,+rdm,+fcma,+jscvt,+dotprod");
        assert_eq!(march("armv9-a").unwrap().version_aarch64(), 9);
        for refused in ["armv7-a", "armv8-a+foo", "armv8-a+nosimd", "x86-64", ""] {
            assert!(march(refused).is_err(), "{refused}");
        }
        assert_eq!(march("native"), Ok(Features::BASELINE));
        assert!(Features::march_aarch64("native", Os::Macos).unwrap().has(Features::SHA3));
    }

    #[test]
    fn processors_and_the_attribute() {
        let mcpu = |t| Features::mcpu_aarch64(t, Os::Linux).unwrap();
        assert_eq!(mcpu("cortex-a72").names(), "+crc,+aes,+sha2");
        assert_eq!(mcpu("cortex-a72+nocrypto").names(), "+crc");
        assert_eq!(mcpu("one-of-next-year"), Features::BASELINE);
        assert_eq!(mcpu("apple-m1"), Features::aarch64(Os::Macos));
        let b = Features::BASELINE;
        let attribute = |t| b.attribute_aarch64(t, Os::Linux);
        for t in ["+crc", "crc", "arch=armv8-a+crc", "no-crc,+crc", "tune=cortex-a53,+crc"] {
            assert_eq!(attribute(t), Ok(Features::CRC), "{t}");
        }
        assert_eq!(attribute("+crc+crypto"), Ok(mcpu("cortex-a53")));
        assert!(attribute("avx2").is_err());
        let all = Features::aarch64(Os::Macos);
        assert_eq!(Features::parse_names(&all.names()), Some(all));
        assert_eq!(b.with(Features::CRC).macros_aarch64(), ["__ARM_FEATURE_CRC32"]);
        assert!(mcpu("cortex-a53").macros_aarch64().contains(&"__ARM_FEATURE_CRYPTO"));
        assert!(!all.key().is_empty() && b.key().is_empty());
    }
}
