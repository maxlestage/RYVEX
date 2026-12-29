//! The processors of RISC-V the code is for: those of Linux (`rv64gc`,
//! `rv32gc`) have the instructions of 16 bits, the extension C, and the
//! backend writes them; `-march=rv64g` says a processor that has none.
//!
//! The code always uses the general set (`IMAFD`), whose floats cross calls
//! in their registers: a name without all of it is refused.

use super::Features;

/// The extensions of the general set, but the instructions of integers.
const GENERAL: [char; 4] = ['m', 'a', 'f', 'd'];

impl Features {
    /// A processor of RISC-V without the instructions of 16 bits. What is
    /// missing is the feature: those of Linux have them, and are the
    /// baseline.
    pub const NO_C: Features = Features(1 << 63);

    /// Not an extension: a caller and a callee on RISC-V 64, LoongArch64 and
    /// MIPS64 give their integers of 32 bits sign-extended to 64, as the
    /// convention of C says ([`extended_words`]). For the code of `ryvex cc`:
    /// a module of another language says nothing of it.
    pub const EXTENDED_WORDS: Features = Features(1 << 62);

    /// Without [`Features::EXTENDED_WORDS`].
    pub fn words_as_they_come(self) -> Features {
        Features(self.0 & !Features::EXTENDED_WORDS.0)
    }

    /// The names of these two in [`Features::names`].
    pub(super) const RISCV: [(&str, Features); 2] =
        [("no-c", Features::NO_C), ("extended-words", Features::EXTENDED_WORDS)];

    /// What `-march=` says on RISC-V of 64 bits (`wide`) or of 32: the name
    /// of an architecture (`rv64gc_zba`) or of a profile (`rva22u64`). The
    /// extensions RYVEX has no use for are passed over.
    pub fn march_riscv(name: &str, wide: bool) -> Result<Features, String> {
        // The profiles: those for applications (`rva`, `rvb`) have C, the
        // sets of integers alone (`rvi20u64`) have no floats.
        if name.starts_with("rva") || name.starts_with("rvb") {
            return Ok(Features::BASELINE);
        }
        let bits = if wide { "rv64" } else { "rv32" };
        let Some(rest) = name.strip_prefix(bits) else {
            return Err(format!("the name of an architecture of RISC-V begins with {bits}{{i,g}} here"));
        };
        let (mut letters, mut compressed) = (String::new(), false);
        for part in rest.split('_') {
            // The letters, each with its version maybe (`i2p1`), up to an
            // extension of several.
            let several = part.find(['z', 's', 'x']).unwrap_or(part.len());
            letters.extend(part[..several].chars().filter(|c| !c.is_ascii_digit() && *c != 'p'));
            compressed |= part[several..].starts_with("zce");
        }
        compressed |= letters.contains('c');
        let has = |c: char| letters.contains('g') || letters.contains(c);
        if !letters.starts_with(['i', 'g']) || !GENERAL.into_iter().all(has) {
            return Err("RYVEX writes code for the processors of RISC-V that have the general set (g, or imafd)".into());
        }
        Ok(if compressed { Features::BASELINE } else { Features::NO_C })
    }

    /// What `"target-features"` of LLVM says on RISC-V: `-c`, or a list that
    /// has the general set and no C.
    pub fn of_llvm_riscv(text: &str) -> Features {
        let last = |name: &str| {
            text.split(',').rfind(|x| x.trim().get(1..) == Some(name)).map(|x| x.trim() == ["+", name].concat())
        };
        match last("c") {
            Some(true) => Features::BASELINE,
            Some(false) => Features::NO_C,
            None if last("d") == Some(true) => Features::NO_C,
            None => Features::BASELINE,
        }
    }
}

/// Whether the code of this thread for RISC-V has instructions of 16 bits.
pub fn compressed() -> bool {
    !super::current().has(Features::NO_C)
}

/// Whether the `i32` parameters of `f`, and the `i32` that is the only result
/// of a function it calls, come sign-extended to 64 bits. The integers of a
/// structure passed in pieces do not, nor those of `_BitInt`: the module of a
/// unit of C with one of them has functions that say so
/// ([`ryvex_ir::Function::cpu`]).
pub fn extended_words(f: &ryvex_ir::Function) -> bool {
    let own = |names: &String| Features::parse_names(names).is_some_and(|f| f.has(Features::EXTENDED_WORDS));
    super::current().has(Features::EXTENDED_WORDS) && f.cpu.as_ref().is_none_or(own)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_extended_by_the_others() {
        let mut f = ryvex_ir::Function::new("f", vec![], None);
        assert!(!extended_words(&f));
        crate::cpu::with(Features::EXTENDED_WORDS.with(Features::NO_C), || {
            let all = crate::cpu::current();
            assert_eq!(Features::parse_names(&all.names()), Some(all));
            assert!(extended_words(&f));
            f.cpu = Some(all.names());
            assert!(extended_words(&f));
            f.cpu = Some(all.words_as_they_come().names());
            assert!(!extended_words(&f));
        });
    }

    #[test]
    fn the_instructions_of_16_bits() {
        let march = |t: &str| Features::march_riscv(t, true);
        for name in ["rv64gc", "rv64imafdc", "rv64gcv_zba", "rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0", "rva22u64"] {
            assert_eq!(march(name), Ok(Features::BASELINE), "{name}");
        }
        for name in ["rv64g", "rv64imafd", "rv64g_zicsr", "rv64imafd_zbc", "rv64gzca"] {
            assert_eq!(march(name), Ok(Features::NO_C), "{name}");
        }
        for name in ["rv64imac", "rv64i", "rv64e", "rv32gc", "rv64", "rvi20u64", "foo"] {
            assert!(march(name).is_err(), "{name}");
        }
        assert_eq!(Features::march_riscv("rv32gc", false), Ok(Features::BASELINE));
        let llvm = Features::of_llvm_riscv;
        assert_eq!(llvm("+64bit,+a,+c,+d,+f,+m,-e"), Features::BASELINE);
        assert_eq!(llvm("+64bit,+a,+d,+f,+m,-b,-c,-e"), Features::NO_C);
        assert_eq!(llvm("+m,+a,+f,+d"), Features::NO_C);
        assert_eq!(llvm(""), Features::BASELINE);
        assert!(super::compressed() && !crate::cpu::with(Features::NO_C, super::compressed));
        assert_eq!(Features::parse_names(&Features::NO_C.names()), Some(Features::NO_C));
        assert!(!Features::NO_C.key().is_empty());
    }
}
