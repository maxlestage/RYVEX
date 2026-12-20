//! The processor the code of 32-bit ARM is for: the version of the
//! architecture, whether it has a unit of floats (VFP), and the convention
//! floats cross calls in, as clang reads them from a triple and from
//! `-march=`, `-mcpu=`, `-mfpu=` and `-mfloat-abi=`.
//!
//! For clang, a triple without a version names the oldest ARM it knows that
//! has `bx`: `arm-linux-gnueabi` and `arm-linux-androideabi` are ARMv4T (the
//! ARM7TDMI) with soft float, `arm-linux-gnueabihf` ARMv6KZ (the
//! ARM1176JZF-S) with VFPv2; `armv5te-...` is ARMv5TE, `armv6-...` ARMv6 with
//! VFPv2, `armv7a-...` ARMv7-A. The `gnueabi` and `androideabi` of a triple
//! pass floats in the core registers (the base standard of the AAPCS), the
//! `gnueabihf` in the VFP registers. RYVEX reads them the same way. The
//! clang of Debian and Ubuntu, patched, reads `arm-linux-gnueabihf` as
//! ARMv7-A (the baseline of their armhf) and `arm-linux-gnueabi` and
//! `arm-linux-androideabi` as ARMv5TE (that of their armel); the code RYVEX
//! writes for the names of clang runs on those processors too, and
//! `-march=armv7-a` asks it for ARMv7-A. RYVEX follows the clang of LLVM
//! and of the NDK, the reference for Android.
//!
//! What the backend of ARM writes for each ([`Level`]):
//!
//! - ARMv7-A: the code it always wrote, A32 or Thumb-2;
//! - ARMv6, ARMv6K, ARMv6KZ: A32 without what ARMv6T2 and ARMv7 added
//!   (`movw` and `movt`: constants from `mov` and `orr`, addresses from a
//!   word in the code; `bfc`), the thread pointer from `__aeabi_read_tp`;
//! - ARMv5TE, ARMv5T: A32 without what ARMv6 added (`uxtb`, `sxth`... are
//!   shifts);
//! - ARMv4T: without `blx` (a call through a register is `mov lr, pc` then
//!   `bx`), its returns by `bx lr` (`pop` into pc does not change to Thumb
//!   there), and its multiplications never write the register they read
//!   first (`Rd` and `Rm` differ before ARMv6).
//!
//! Without VFP (ARMv4T and ARMv5 have none, as with clang, and
//! `-mfloat-abi=soft` takes it away), floats are computed by the functions of
//! the run-time ABI of ARM (`__aeabi_dadd`, `__aeabi_dcmplt`,
//! `__aeabi_d2iz`...), which libgcc and compiler-rt have, and the divisions
//! of integers by functions of the backend. Thumb code is Thumb-2: refused
//! before ARMv7.
//!
//! Whether one is set is per thread ([`with`], [`scoped`]), as the
//! processor of x86-64 ([`crate::cpu`]) and the instruction set of ARMv7
//! ([`crate::thumb`]) are: ARMv7-A with VFPv3 and the hard-float convention
//! by default (Android passes floats in the core registers whatever this
//! says, [`crate::Target::softfp`]). [`Profile::key`] is part of the keys of
//! the code kept between builds ([`crate::reuse`]): nothing for the
//! default, whose keys stay those of before.

use std::cell::Cell;

/// A version of the ARM architecture, in order: each runs the code of
/// those before.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// ARMv4T: the ARM7TDMI, the ARM920T.
    V4t,
    /// ARMv5T: `blx`, `clz`.
    V5t,
    /// ARMv5TE: `ldrd`, `strd` and the products of DSP.
    V5te,
    /// ARMv6: `uxtb`, `sxth`, `rev`, `ssat`, `ldrex`...
    V6,
    /// ARMv6K: the multiprocessing of ARMv6 (`ldrexb`, `clrex`, `yield`).
    V6k,
    /// ARMv6KZ: ARMv6K with the security extensions (the ARM1176JZF-S).
    V6kz,
    /// ARMv7-A.
    V7,
}

/// The levels with the names of their triples and of `-march=`, the
/// processor clang writes in the build attributes for each
/// (`Tag_CPU_name`), and the value of `Tag_CPU_arch`.
const LEVELS: [(Level, &str, &str, u8); 7] = [
    (Level::V4t, "armv4t", "arm7tdmi", 2),
    (Level::V5t, "armv5t", "arm10tdmi", 3),
    (Level::V5te, "armv5te", "arm1022e", 4),
    (Level::V6, "armv6", "arm1136jf-s", 6),
    (Level::V6k, "armv6k", "mpcore", 6),
    (Level::V6kz, "armv6kz", "arm1176jzf-s", 6),
    (Level::V7, "armv7-a", "", 10),
];

impl Level {
    /// `armv4t`, `armv6kz`, `armv7-a`.
    pub fn name(self) -> &'static str {
        LEVELS.iter().find(|l| l.0 == self).expect("every level").1
    }

    /// The processor clang names in the build attributes of the objects
    /// of the level (`Tag_CPU_name`): none for ARMv7-A.
    pub fn cpu_name(self) -> Option<&'static str> {
        Some(LEVELS.iter().find(|l| l.0 == self).expect("every level").2).filter(|n| !n.is_empty())
    }

    /// `Tag_CPU_arch` of the build attributes, as clang writes it (6 for
    /// every ARMv6).
    pub fn cpu_arch(self) -> u8 {
        LEVELS.iter().find(|l| l.0 == self).expect("every level").3
    }

    /// The value of `__ARM_ARCH`.
    pub fn number(self) -> u8 {
        match self {
            Level::V4t => 4,
            Level::V5t | Level::V5te => 5,
            Level::V6 | Level::V6k | Level::V6kz => 6,
            Level::V7 => 7,
        }
    }

    /// The macro clang defines for the level (`__ARM_ARCH_5TE__`).
    pub fn macro_name(self) -> &'static str {
        match self {
            Level::V4t => "__ARM_ARCH_4T__",
            Level::V5t => "__ARM_ARCH_5T__",
            Level::V5te => "__ARM_ARCH_5TE__",
            Level::V6 => "__ARM_ARCH_6__",
            Level::V6k => "__ARM_ARCH_6K__",
            Level::V6kz => "__ARM_ARCH_6KZ__",
            Level::V7 => "__ARM_ARCH_7A__",
        }
    }

    /// Whether the processor has VFP unless told otherwise, as clang has
    /// it: from ARMv6 on (VFPv2 there, VFPv3 on ARMv7-A).
    pub fn has_vfp(self) -> bool {
        self >= Level::V6
    }

    /// `blx` to a register (ARMv5T on).
    pub fn has_blx(self) -> bool {
        self >= Level::V5t
    }

    /// `uxtb`, `sxtb`, `uxth`, `sxth`, `ssat`, `usat` (ARMv6 on); and
    /// multiplications whose result may be the register they read first.
    pub fn has_v6(self) -> bool {
        self >= Level::V6
    }

    /// `movw`, `movt`, `bfc` (ARMv6T2, here ARMv7), the thread pointer in
    /// `TPIDRURO` as clang reads it (ARMv7), and Thumb-2.
    pub fn has_v7(self) -> bool {
        self >= Level::V7
    }

    /// The level of the architecture of a triple (`arm`, `armv5te`,
    /// `armv6kz`, `armv7a`, `thumbv7a`...), whose environment passes floats
    /// in the VFP registers (`gnueabihf`) or not: `None` for a name that is
    /// not one of ARM, an error for a version RYVEX does not write code
    /// for. `arm` alone is ARMv4T, but ARMv6KZ with `gnueabihf`, as clang
    /// has it.
    pub fn of_triple(arch: &str, hard_float: bool) -> Option<Result<Level, String>> {
        let refused = |why: &str| Some(Err(format!("{arch}: {why}")));
        Some(Ok(match arch {
            "arm" if hard_float => Level::V6kz,
            "arm" | "armv4t" => Level::V4t,
            "armv5" | "armv5t" => Level::V5t,
            "armv5te" | "armv5tej" | "armv5e" => Level::V5te,
            "armv6" | "armv6j" => Level::V6,
            "armv6k" => Level::V6k,
            "armv6kz" | "armv6zk" | "armv6z" => Level::V6kz,
            "armv7" | "armv7a" | "armv7l" | "armv7hl" | "armhf" | "thumbv7" | "thumbv7a" | "thumbv7l" | "thumbv7hl" => {
                Level::V7
            }
            "armv4" | "armv3" | "armv2" | "armv2a" => {
                return refused("RYVEX writes code for ARMv4T and later (the returns of ARM need bx)");
            }
            "armv6t2" | "armv6m" | "armv6-m" | "thumbv6m" | "armv7m" | "armv7em" | "armv7r" | "thumbv7m"
            | "thumbv7em" | "armv8m.base" | "armv8m.main" | "thumbv8m.base" | "thumbv8m.main" => {
                return refused("RYVEX writes code for ARMv4T to ARMv7-A, not for the M and R profiles or ARMv6T2");
            }
            "thumb" | "thumbv4t" | "thumbv5" | "thumbv5te" | "thumbv6" | "thumbv6k" | "thumbv6kz" => {
                return refused("RYVEX writes Thumb-2 code only, which ARMv7 has: use an armv7a triple with -mthumb");
            }
            _ if arch.starts_with("armv8") || arch.starts_with("armv9") || arch.starts_with("thumbv8") => {
                return refused("RYVEX writes 32-bit ARM code up to ARMv7-A: name armv7a, which ARMv8 runs");
            }
            _ => return None,
        }))
    }

    /// The level `-march=NAME` names, an extension after `+` ignored
    /// (`armv7-a+neon`): the A32 code of ARMv7-A for ARMv8 and later, which
    /// run it. An error for a name RYVEX does not write code for.
    pub fn of_march(name: &str) -> Result<Level, String> {
        let base = name.split('+').next().unwrap_or("");
        let refused = |why: &str| Err(format!("-march={name}: {why}"));
        Ok(match base {
            "armv4t" => Level::V4t,
            "armv5" | "armv5t" => Level::V5t,
            "armv5te" | "armv5tej" | "armv5e" => Level::V5te,
            "armv6" | "armv6j" => Level::V6,
            "armv6k" => Level::V6k,
            "armv6kz" | "armv6zk" | "armv6z" => Level::V6kz,
            "armv7-a" | "armv7a" | "armv7" | "armv7ve" => Level::V7,
            _ if base.starts_with("armv8") && !base.contains("-m") && !base.contains("-r") => Level::V7,
            _ if base.starts_with("armv9") => Level::V7,
            "armv4" | "armv3" | "armv2" | "armv2a" => {
                return refused("RYVEX writes code for ARMv4T and later (the returns of ARM need bx)");
            }
            _ => return refused("RYVEX writes code for ARMv4T, ARMv5T, ARMv5TE, ARMv6, ARMv6K, ARMv6KZ and ARMv7-A"),
        })
    }

    /// The level and the unit of floats of a processor `-mcpu=NAME` names
    /// (`arm926ej-s`, `arm1176jzf-s`, `cortex-a9`): those of ARMv8 and later
    /// run the code of ARMv7-A. `None` for `generic`, which keeps those of
    /// the triple; an error for a processor RYVEX does not know.
    pub fn of_mcpu(name: &str) -> Option<Result<(Level, bool), String>> {
        let base = name.split('+').next().unwrap_or("");
        Some(Ok(match base {
            "generic" => return None,
            "arm7tdmi" | "arm7tdmi-s" | "arm710t" | "arm720t" | "arm9" | "arm9tdmi" | "arm920" | "arm920t"
            | "arm922t" | "arm940t" | "ep9312" => (Level::V4t, false),
            "arm10tdmi" | "arm1020t" => (Level::V5t, false),
            "arm9e" | "arm946e-s" | "arm966e-s" | "arm968e-s" | "arm10e" | "arm1020e" | "arm1022e" | "arm926ej-s"
            | "xscale" | "iwmmxt" | "iwmmxt2" => (Level::V5te, false),
            "arm1136j-s" => (Level::V6, false),
            "arm1136jf-s" => (Level::V6, true),
            "mpcorenovfp" => (Level::V6k, false),
            "mpcore" => (Level::V6k, true),
            "arm1176jz-s" => (Level::V6kz, false),
            "arm1176jzf-s" => (Level::V6kz, true),
            _ if base.starts_with("cortex-a") || base.starts_with("neoverse-") => (Level::V7, true),
            "krait" | "swift" | "cyclone" | "exynos-m3" | "exynos-m4" | "exynos-m5" | "kryo" => (Level::V7, true),
            _ => {
                return Some(Err(format!(
                    "-mcpu={name}: RYVEX knows the processors of ARMv4T to ARMv6KZ (arm7tdmi, arm926ej-s, \
                     arm1136jf-s, arm1176jzf-s...) and those of the A profile (cortex-a...)"
                )));
            }
        }))
    }
}

/// The processor and the convention of the floats of the code of 32-bit ARM.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Profile {
    pub level: Level,
    /// The processor has VFP, which computes the floats (VFPv2 before
    /// ARMv7, VFPv3 on ARMv7-A, with 16 `d` registers): without it, the
    /// functions of the run-time ABI compute them.
    pub vfp: bool,
    /// Floats cross calls in the VFP registers (the AAPCS-VFP, `gnueabihf`,
    /// `-mfloat-abi=hard`), not in the core ones (`gnueabi`, `androideabi`,
    /// `-mfloat-abi=softfp` and `soft`).
    pub hard_float: bool,
}

impl Default for Profile {
    fn default() -> Profile {
        Profile::DEFAULT
    }
}

impl Profile {
    /// ARMv7-A, VFPv3, the hard-float convention: what RYVEX wrote before
    /// the other versions.
    pub const DEFAULT: Profile = Profile { level: Level::V7, vfp: true, hard_float: true };

    /// What a triple says, from the name of its architecture (`arm`,
    /// `armv6`, `armv7a`) and whether its environment passes floats in the
    /// VFP registers (`gnueabihf`): `None` when the architecture is not
    /// ARM. The unit of floats is that of the level; a convention of hard
    /// float without one is refused.
    pub fn of_triple(arch: &str, hard_float: bool) -> Option<Result<Profile, String>> {
        let level = match Level::of_triple(arch, hard_float)? {
            Ok(level) => level,
            Err(e) => return Some(Err(e)),
        };
        let p = Profile { level, vfp: level.has_vfp(), hard_float };
        Some(p.checked().map_err(|e| format!("{arch}: {e}")))
    }

    /// Whether floats are computed without VFP, by the functions of the
    /// run-time ABI.
    pub fn soft_float(self) -> bool {
        !self.vfp
    }

    /// The profile once `-mfpu=NAME` is read: `none` and `softvfp` take
    /// VFP away, the units of VFP and NEON give it (the backend uses what
    /// VFPv2 has of them). An error for a name RYVEX does not know.
    pub fn with_fpu(self, name: &str) -> Result<Profile, String> {
        let vfp = match name {
            "none" | "softvfp" => false,
            "vfp"
            | "vfpv2"
            | "vfpv3"
            | "vfpv3-d16"
            | "vfpv3-fp16"
            | "vfpv3-d16-fp16"
            | "vfpv4"
            | "vfpv4-d16"
            | "neon"
            | "neon-vfpv3"
            | "neon-fp16"
            | "neon-vfpv4"
            | "fp-armv8"
            | "neon-fp-armv8"
            | "crypto-neon-fp-armv8"
            | "fpv5-d16" => true,
            "auto" | "default" => return Ok(self),
            _ => {
                return Err(format!(
                    "-mfpu={name}: RYVEX computes floats with VFP and its 16 d registers (vfpv2, vfpv3-d16, \
                     neon...) or without a unit of floats (none)"
                ));
            }
        };
        Ok(Profile { vfp, ..self })
    }

    /// The profile once `-mfloat-abi=NAME` is read: `soft` without VFP and
    /// floats in the core registers, `softfp` floats in the core registers
    /// (VFP computing them where the processor has it), `hard` in the VFP
    /// registers.
    pub fn with_float_abi(self, name: &str) -> Result<Profile, String> {
        match name {
            "soft" => Ok(Profile { vfp: false, hard_float: false, ..self }),
            "softfp" => Ok(Profile { hard_float: false, ..self }),
            "hard" => Ok(Profile { hard_float: true, ..self }),
            _ => Err(format!("-mfloat-abi={name}: the conventions are soft, softfp and hard")),
        }
    }

    /// The profile if RYVEX writes code for it: the hard-float convention
    /// needs VFP, and VFP is used from ARMv6 on.
    pub fn checked(self) -> Result<Profile, String> {
        if self.hard_float && !self.vfp {
            return Err("the hard-float convention (gnueabihf, -mfloat-abi=hard) passes floats in the registers \
                        of VFP, which this processor does not have: use -mfloat-abi=soft and a gnueabi triple"
                .into());
        }
        if self.vfp && !self.level.has_vfp() {
            return Err(format!(
                "{}: RYVEX computes floats with VFP from ARMv6 on; on ARMv5 and ARMv4T it calls the functions of \
                 the run-time ABI (-mfloat-abi=soft, -mfpu=none)",
                self.level.name()
            ));
        }
        Ok(self)
    }

    /// `armv7-a+vfp-hf`, `armv4t`, `armv6kz+vfp-hf`: the level, `+vfp` with
    /// VFP, `-hf` with the hard-float convention.
    pub fn name(self) -> String {
        format!(
            "{}{}{}",
            self.level.name(),
            if self.vfp { "+vfp" } else { "" },
            if self.hard_float { "-hf" } else { "" }
        )
    }

    /// The profile of a [`Profile::name`].
    pub fn parse_name(s: &str) -> Option<Profile> {
        let (s, hard_float) = match s.strip_suffix("-hf") {
            Some(s) => (s, true),
            None => (s, false),
        };
        let (s, vfp) = match s.strip_suffix("+vfp") {
            Some(s) => (s, true),
            None => (s, false),
        };
        let level = LEVELS.iter().find(|l| l.1 == s)?.0;
        Profile { level, vfp, hard_float }.checked().ok()
    }

    /// Bytes for the keys of the code kept: none for the default, the code
    /// of every build before the other versions.
    pub fn key(self) -> Vec<u8> {
        if self == Profile::DEFAULT { vec![] } else { self.name().into_bytes() }
    }
}

thread_local! {
    static CURRENT: Cell<Profile> = const { Cell::new(Profile::DEFAULT) };
}

/// The profile of the code of ARM compiled on this thread:
/// [`Profile::DEFAULT`] unless [`with`] says otherwise.
pub fn current() -> Profile {
    CURRENT.with(Cell::get)
}

/// Runs `body` with `profile` for the code of ARM compiled on this thread.
pub fn with<R>(profile: Profile, body: impl FnOnce() -> R) -> R {
    let _scope = scoped(profile);
    body()
}

/// `profile` for the code compiled on this thread until the value returned
/// is dropped, when the one of before comes back.
#[must_use]
pub fn scoped(profile: Profile) -> Scope {
    Scope(CURRENT.with(|c| c.replace(profile)))
}

/// What [`scoped`] gives: the profile to restore.
pub struct Scope(Profile);

impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|c| c.set(self.0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The triples as clang 21 reads them: `arm` is ARMv4T, `armv6` has
    /// VFPv2, `gnueabihf` without VFP is refused.
    #[test]
    fn triples_as_clang_reads_them() {
        let p = |arch, hf| Profile::of_triple(arch, hf).unwrap();
        assert_eq!(p("arm", false), Ok(Profile { level: Level::V4t, vfp: false, hard_float: false }));
        assert_eq!(p("arm", true), Ok(Profile { level: Level::V6kz, vfp: true, hard_float: true }));
        assert_eq!(p("armv5te", false), Ok(Profile { level: Level::V5te, vfp: false, hard_float: false }));
        assert_eq!(p("armv6", true), Ok(Profile { level: Level::V6, vfp: true, hard_float: true }));
        assert_eq!(p("armv6kz", false), Ok(Profile { level: Level::V6kz, vfp: true, hard_float: false }));
        assert_eq!(p("armv7a", true), Ok(Profile::DEFAULT));
        assert_eq!(p("thumbv7a", true), Ok(Profile::DEFAULT));
        assert!(p("armv5te", true).unwrap_err().contains("hard-float"));
        assert!(p("armv4", false).unwrap_err().contains("bx"));
        assert!(p("thumbv6m", false).is_err());
        assert!(p("armv8a", true).unwrap_err().contains("armv7a"));
        assert!(Profile::of_triple("aarch64", false).is_none());
    }

    #[test]
    fn options_of_the_processor() {
        assert_eq!(Level::of_march("armv5te").unwrap(), Level::V5te);
        assert_eq!(Level::of_march("armv7-a+neon").unwrap(), Level::V7);
        assert_eq!(Level::of_march("armv8.2-a").unwrap(), Level::V7);
        assert!(Level::of_march("armv7-m").is_err());
        assert_eq!(Level::of_mcpu("arm926ej-s"), Some(Ok((Level::V5te, false))));
        assert_eq!(Level::of_mcpu("arm1176jzf-s"), Some(Ok((Level::V6kz, true))));
        assert_eq!(Level::of_mcpu("cortex-a53"), Some(Ok((Level::V7, true))));
        assert_eq!(Level::of_mcpu("generic"), None);
        assert!(Level::of_mcpu("cortex-m4").unwrap().is_err());
        let v6 = Profile { level: Level::V6, vfp: true, hard_float: false };
        assert!(!v6.with_fpu("none").unwrap().vfp);
        assert_eq!(v6.with_float_abi("soft").unwrap(), Profile { vfp: false, ..v6 });
        assert!(v6.with_float_abi("hard").unwrap().hard_float);
        let v5 = Profile { level: Level::V5te, vfp: false, hard_float: false };
        assert!(v5.with_fpu("vfp").unwrap().checked().is_err());
    }

    #[test]
    fn names_and_keys() {
        for level in LEVELS.map(|l| l.0) {
            for (vfp, hard_float) in [(false, false), (true, false), (true, true)] {
                let p = Profile { level, vfp, hard_float };
                if p.checked().is_ok() {
                    assert_eq!(Profile::parse_name(&p.name()), Some(p), "{}", p.name());
                }
            }
        }
        assert_eq!(Profile::DEFAULT.name(), "armv7-a+vfp-hf");
        assert!(Profile::DEFAULT.key().is_empty());
        assert_eq!(with(Profile::parse_name("armv4t").unwrap(), || current().key()), b"armv4t");
        assert_eq!(current(), Profile::DEFAULT);
        assert_eq!(Profile::parse_name("armv5te+vfp"), None);
    }
}
