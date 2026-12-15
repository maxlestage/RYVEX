//! The Thumb-2 instruction set of ARMv7 (`-mthumb` of clang and GCC, the
//! `thumbv7` triples and the target feature `+thumb-mode` of LLVM): the
//! backend of ARMv7 then writes its functions in Thumb-2, instructions of
//! 2 and 4 bytes, instead of A32, whose instructions all have 4. Its
//! selection of instructions and its allocation of registers are the same;
//! the code is smaller.
//!
//! A function of Thumb code is aligned to 2 bytes, one of A32 code to 4
//! ([`crate::CompiledFunction::is_thumb`]): the ELF writer gives the symbol
//! of a Thumb function the value of its address plus 1 (the bit of Thumb
//! of `STT_FUNC`), as assemblers do, and puts the mapping symbols `$t`
//! and `$a` (and `$d` where words of data are among the instructions) that
//! disassemblers and debuggers read, in every object of ARMv7, as clang
//! does. Calls between the two sets go through `blx`, which the linker
//! writes in the place of a `bl` (`R_ARM_THM_CALL`, `R_ARM_CALL`) when the
//! function called is of the other set; returns and calls through
//! registers interwork by the low bit of the address.
//!
//! Whether it is asked is per thread ([`with`], [`scoped`]), as the
//! processor ([`crate::cpu`]) and the realignment of the stack
//! ([`crate::realign`]) are. Off by default, as with clang (whose driver
//! writes A32 for `armv7`, `thumbv7` and `armv7a-linux-androideabi`
//! triples unless told `-mthumb`; the build systems of the NDK pass
//! `-mthumb` for their default mode, thumb, and nothing for arm, which
//! relies on that default). The keys of the code kept between builds have it
//! ([`crate::reuse`], [`key`]); the backends but that of ARMv7 do not read
//! it.

use std::cell::Cell;

thread_local! {
    static CURRENT: Cell<bool> = const { Cell::new(false) };
}

/// Whether the code of ARMv7 compiled on this thread is Thumb-2: false
/// unless [`with`] says otherwise.
pub fn current() -> bool {
    CURRENT.with(Cell::get)
}

/// Runs `body` with the code of ARMv7 in Thumb-2 (`on`) or in A32.
pub fn with<R>(on: bool, body: impl FnOnce() -> R) -> R {
    let _scope = scoped(on);
    body()
}

/// `on` for the code compiled on this thread until the value returned is
/// dropped, when the setting of before comes back.
#[must_use]
pub fn scoped(on: bool) -> Scope {
    Scope(CURRENT.with(|c| c.replace(on)))
}

/// What [`scoped`] gives: the setting to restore.
pub struct Scope(bool);

impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|c| c.set(self.0));
    }
}

/// Bytes for the keys of the code kept: none for A32, the code of every
/// build before this option.
pub fn key() -> Vec<u8> {
    if current() { b"thumb".to_vec() } else { vec![] }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_per_thread_and_off_by_default() {
        assert!(!current());
        with(true, || {
            assert!(current());
            std::thread::spawn(|| assert!(!current())).join().unwrap();
        });
        assert!(!current());
        assert!(key().is_empty());
        assert_eq!(with(true, key), b"thumb");
    }
}
