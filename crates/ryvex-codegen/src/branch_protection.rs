//! What the processor checks of the jumps by a register and of the returns,
//! where the code says that it is made for it: `-fcf-protection=` of x86
//! and `-mbranch-protection=` of AArch64.
//!
//! * The places a jump or a call by a register may go to start with an
//!   instruction that says so ([`Protection::branch`]): `endbr64` or
//!   `endbr32` on x86, where the tables of a `switch` are jumped through with
//!   `notrack`; `bti c` and `bti j` on AArch64. They are the start of a
//!   function, the blocks where the unwinder comes, and where a call of
//!   `setjmp` returns again; on AArch64 the blocks of a table too.
//! * The address a function returns to is signed with its stack pointer when
//!   it is written in memory, and checked when it comes back
//!   ([`Protection::returns`]): `paciasp` and `autiasp` of AArch64.
//! * The calls and returns go by pairs, so that the processor may keep a
//!   second stack of the addresses ([`Protection::stack`]). The code of
//!   RYVEX is made so, but for a `__builtin_longjmp`: a module with one does
//!   not say it.
//!
//! Every one of these instructions is one that does nothing on the
//! processors before. An object of ELF says what all its code does in
//! `.note.gnu.property` ([`note`]): the linker keeps what every object of a
//! program says, and the system then asks the processor to check it.
//!
//! The setting is per thread ([`scoped`]), as the red zone
//! ([`crate::red_zone`]) is; [`key`] is part of the key of the code kept by
//! an incremental build ([`crate::reuse`]): nothing without protection.

use crate::Arch;
use ryvex_ir::{Data, Linkage};
use std::cell::Cell;

/// Which functions of AArch64 sign the address they return to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Returns {
    #[default]
    Plain,
    /// Those that write it in memory.
    Signed,
    /// All of them (`pac-ret+leaf`).
    SignedInLeaves,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Protection {
    pub branch: bool,
    pub returns: Returns,
    pub stack: bool,
}

impl Protection {
    /// What `-fcf-protection=` of x86 asks for (`full` without a value).
    pub fn of_x86(value: &str) -> Option<Protection> {
        let (branch, stack) = match value {
            "full" => (true, true),
            "branch" => (true, false),
            "return" => (false, true),
            "none" => (false, false),
            _ => return None,
        };
        Some(Protection { branch, stack, returns: Returns::Plain })
    }

    /// What `-mbranch-protection=` of AArch64 asks for: `none`,
    /// `standard`, or some of `bti`, `pac-ret`, which `leaf` may follow, and
    /// `gcs`, with `+` between them.
    pub fn of_aarch64(value: &str) -> Result<Protection, String> {
        match value {
            "none" => return Ok(Protection::default()),
            "standard" => return Ok(Protection { branch: true, returns: Returns::Signed, stack: true }),
            _ => {}
        }
        let mut p = Protection::default();
        let mut signed = false;
        for word in value.split('+') {
            match word {
                "bti" => p.branch = true,
                "gcs" => p.stack = true,
                "pac-ret" => p.returns = Returns::Signed,
                "leaf" if signed => p.returns = Returns::SignedInLeaves,
                "b-key" if signed => return Err("RYVEX signs with the key A only".into()),
                "pc" if signed => return Err("RYVEX signs with the stack pointer only".into()),
                _ => return Err(format!("{word:?} is not a protection (none, standard, bti, pac-ret[+leaf], gcs)")),
            }
            signed = matches!(word, "pac-ret" | "leaf") || signed && word == "b-key";
        }
        Ok(p)
    }

    /// Whether anything is asked for.
    pub fn any(self) -> bool {
        self != Protection::default()
    }

    /// Whether a function signs the address it returns to, `kept` in memory
    /// while it runs or not.
    pub fn signs(self, kept: bool) -> bool {
        match self.returns {
            Returns::Plain => false,
            Returns::Signed => kept,
            Returns::SignedInLeaves => true,
        }
    }

    /// The protection in a byte: that of [`key`], and of a request to
    /// another machine.
    pub fn byte(self) -> u8 {
        let returns = match self.returns {
            Returns::Plain => 0,
            Returns::Signed => 1,
            Returns::SignedInLeaves => 2,
        };
        u8::from(self.branch) | u8::from(self.stack) << 1 | returns << 2
    }

    /// The protection of a [`Protection::byte`].
    pub fn from_byte(byte: u8) -> Option<Protection> {
        let returns = match byte >> 2 {
            0 => Returns::Plain,
            1 => Returns::Signed,
            2 => Returns::SignedInLeaves,
            _ => return None,
        };
        Some(Protection { branch: byte & 1 != 0, stack: byte & 2 != 0, returns })
    }

    /// The macros by which the assembly of a header or of a `.S` knows it.
    pub fn macros(self, arch: Arch) -> Vec<(&'static str, String)> {
        let mut out = vec![];
        match arch {
            Arch::X86_64 | Arch::I686 if self.any() => {
                out.push(("__CET__", (u8::from(self.branch) | u8::from(self.stack) << 1).to_string()));
            }
            Arch::Aarch64 => {
                if self.branch {
                    out.push(("__ARM_FEATURE_BTI_DEFAULT", "1".into()));
                }
                if self.stack {
                    out.push(("__ARM_FEATURE_GCS_DEFAULT", "1".into()));
                }
                match self.returns {
                    Returns::Plain => {}
                    Returns::Signed => out.push(("__ARM_FEATURE_PAC_DEFAULT", "1".into())),
                    Returns::SignedInLeaves => out.push(("__ARM_FEATURE_PAC_DEFAULT", "5".into())),
                }
            }
            _ => {}
        }
        out
    }
}

thread_local! {
    static CURRENT: Cell<Protection> = const { Cell::new(Protection { branch: false, returns: Returns::Plain, stack: false }) };
}

/// The protection of the code compiled on this thread: none unless
/// [`scoped`] says otherwise.
pub fn current() -> Protection {
    CURRENT.with(Cell::get)
}

/// `protection` for the code compiled on this thread until the value
/// returned is dropped, when the setting of before comes back.
#[must_use]
pub fn scoped(protection: Protection) -> Scope {
    Scope(CURRENT.with(|c| c.replace(protection)))
}

/// What [`scoped`] gives: the setting to restore.
pub struct Scope(Protection);

impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|c| c.set(self.0));
    }
}

/// Bytes for the keys of the code kept: none without protection. That the
/// calls go by pairs is said by the object, and changes no code.
pub fn key() -> Vec<u8> {
    let p = Protection { stack: false, ..current() };
    if p.any() { vec![p.byte()] } else { vec![] }
}

/// The section `.note.gnu.property` of an object of ELF made on this thread
/// that has a protection: the property `GNU_PROPERTY_X86_FEATURE_1_AND` or
/// `GNU_PROPERTY_AARCH64_FEATURE_1_AND`, whose bits the linker keeps where
/// every object has them. `None` without protection.
pub fn note(arch: Arch) -> Option<Data> {
    let p = current();
    let (property, bits, word) = match arch {
        Arch::X86_64 | Arch::I686 => {
            let word = if arch == Arch::X86_64 { 8 } else { 4 };
            (0xc000_0002u32, u32::from(p.branch) | u32::from(p.stack) << 1, word)
        }
        Arch::Aarch64 => {
            let signed = u32::from(p.returns != Returns::Plain);
            (0xc000_0000, u32::from(p.branch) | signed << 1 | u32::from(p.stack) << 2, 8)
        }
        _ => return None,
    };
    if bits == 0 {
        return None;
    }
    let mut described: Vec<u8> = [property, 4, bits].iter().flat_map(|x| x.to_le_bytes()).collect();
    described.resize(described.len().next_multiple_of(word), 0);
    // The size of the name, that of the description, and the type
    // NT_GNU_PROPERTY_TYPE_0.
    let mut bytes: Vec<u8> = [4, described.len() as u32, 5].iter().flat_map(|x| x.to_le_bytes()).collect();
    bytes.extend(b"GNU\0");
    bytes.extend(described);
    Some(Data {
        name: "__ryvex_gnu_property".into(),
        linkage: Linkage::Local,
        writable: false,
        align: word as u32,
        bytes,
        zeros: 0,
        section: Some(".note.gnu.property".into()),
        relocs: vec![],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_options_and_their_bytes() {
        let arm = |v: &str| Protection::of_aarch64(v);
        let p = |branch, returns, stack| Protection { branch, returns, stack };
        assert_eq!(arm("standard"), Ok(p(true, Returns::Signed, true)));
        assert_eq!(arm("none"), Ok(Protection::default()));
        assert_eq!(arm("bti"), Ok(p(true, Returns::Plain, false)));
        assert_eq!(arm("pac-ret+leaf+bti"), Ok(p(true, Returns::SignedInLeaves, false)));
        assert_eq!(arm("bti+pac-ret"), Ok(p(true, Returns::Signed, false)));
        for wrong in ["", "leaf", "bti+leaf", "pac-ret+b-key", "pac-ret+pc", "some"] {
            assert!(arm(wrong).is_err(), "{wrong}");
        }
        assert_eq!(Protection::of_x86("full"), Some(p(true, Returns::Plain, true)));
        assert_eq!(Protection::of_x86("check"), None);
        for value in ["none", "bti", "pac-ret", "pac-ret+leaf", "standard", "gcs+pac-ret+leaf"] {
            let p = arm(value).unwrap();
            assert_eq!(Protection::from_byte(p.byte()), Some(p));
        }
        assert_eq!(Protection::from_byte(12), None);
    }

    #[test]
    fn the_note_of_an_object() {
        assert!(note(Arch::X86_64).is_none() && key().is_empty());
        let _scope = scoped(Protection::of_x86("full").unwrap());
        let x64 = note(Arch::X86_64).unwrap();
        let wanted = b"\x04\0\0\0\x10\0\0\0\x05\0\0\0GNU\0\x02\0\0\xc0\x04\0\0\0\x03\0\0\0\0\0\0\0";
        assert_eq!((&x64.bytes[..], x64.align), (&wanted[..], 8));
        assert_eq!(note(Arch::I686).unwrap().bytes.len(), 28);
        assert!(note(Arch::Riscv64).is_none());
        // Of two builds that only differ by the second stack, the code is
        // the same.
        assert_eq!(key(), [1]);
    }
}
