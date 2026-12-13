//! Position-independent code, for the shared libraries and the executables
//! of position (PIE) of Linux, and the visibility of symbols.
//!
//! Code written for an executable of fixed address (the [`Model::Static`]
//! of every build unless asked) reaches the symbols it names by their
//! address relative to the instruction, which the linker resolves: in an
//! executable, a variable of a shared library is copied into it (a copy
//! relocation), and a function of one is called through its PLT entry.
//! Neither holds in a shared library, whose symbols the dynamic linker may
//! bind to those of another module (a symbol that the executable defines
//! wins over the library's own), nor for an undefined symbol in an
//! executable of position. In those models the backends read the address
//! of such a symbol from the global offset table (GOT) that the linker
//! builds, with the relocations it expects there:
//!
//! - [`Model::Pie`] (`-fPIE`): the symbols the module does not define go
//!   through the GOT; those it defines are reached directly, an executable
//!   being first in the order of the dynamic linker.
//! - [`Model::Pic`] (`-fPIC`): the symbols the module exports go through
//!   the GOT too, but those that are hidden (see below), which no other
//!   module sees.
//!
//! Calls are relative in every model: the linker sends those to a symbol of
//! another module through its PLT entry. On x86-64 the address read from
//! the GOT is a `mov reg, [rip + sym@GOTPCREL]` (`R_X86_64_REX_GOTPCRELX`,
//! which the linker turns into a `lea` when the symbol is in the same
//! module); on AArch64 an `adrp` to the page of the entry and an `ldr` of it
//! (`R_AARCH64_ADR_GOT_PAGE`, `R_AARCH64_LD64_GOT_LO12_NC`); on RISC-V 64 an
//! `auipc` to the entry and an `ld` (`R_RISCV_GOT_HI20`,
//! `R_RISCV_PCREL_LO12_I`); on LoongArch64 a `pcalau12i` and an `ld.d`
//! (`R_LARCH_GOT_PC_HI20`, `R_LARCH_GOT_PC_LO12`); on s390x an `lgrl`
//! (`R_390_GOTENT`); on PowerPC64 LE, whose code keeps no TOC pointer, the
//! TOC pointer of the module computed into `r2` from the address of the
//! instruction, then an `addis` and an `ld` (`R_PPC64_GOT16_HA`,
//! `R_PPC64_GOT16_LO_DS`). The backends of the other targets have no such
//! code: [`Model::Static`] only.
//!
//! The data of the module that holds addresses goes, in those models, from
//! `.rodata` to `.data.rel.ro`: the dynamic linker writes the addresses
//! there when it loads the module, and the section is read-only after that
//! (RELRO). A library therefore has no relocation of text (`TEXTREL`). The
//! tables of unwinding name the code of the module through local symbols,
//! which no other module can take the place of.
//!
//! A symbol of [`Position::hidden`] has the visibility `STV_HIDDEN` in the
//! ELF object: seen by the other objects of the same library or executable,
//! never by another module (C's `__attribute__((visibility("hidden")))` and
//! `-fvisibility=hidden`).
//!
//! As the layout of the code ([`crate::layout`]), the choice is per thread
//! ([`with`]); it is part of the key of the code kept by an incremental
//! build ([`crate::reuse`]).

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

/// How the code reaches the addresses of symbols.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Model {
    /// An executable of fixed address: every address is relative or
    /// absolute, as the linker resolves it.
    #[default]
    Static,
    /// An executable of position (`-fPIE`): the symbols the module does not
    /// define are reached through the GOT.
    Pie,
    /// A shared library (`-fPIC`): the symbols other modules may define in
    /// its place too.
    Pic,
}

impl Model {
    pub fn name(self) -> &'static str {
        match self {
            Model::Static => "static",
            Model::Pie => "pie",
            Model::Pic => "pic",
        }
    }

    /// Whether the code may be loaded at any address.
    pub fn is_relocatable(self) -> bool {
        self != Model::Static
    }
}

/// What the code compiled on a thread is: its model, and the symbols that
/// are hidden.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Position {
    pub model: Model,
    /// The symbols of visibility `STV_HIDDEN`, defined by the module or not.
    pub hidden: BTreeSet<String>,
}

impl Position {
    pub fn new(model: Model, hidden: impl IntoIterator<Item = String>) -> Position {
        Position { model, hidden: hidden.into_iter().collect() }
    }

    /// Whether the address of `symbol` is read from the GOT: `local` says
    /// the module defines it with no linkage outside (`static`), `defined`
    /// that the module defines it.
    pub fn through_got(&self, symbol: &str, defined: bool, local: bool) -> bool {
        match self.model {
            Model::Static => false,
            Model::Pie => !defined && !self.hidden.contains(symbol),
            Model::Pic => !local && !self.hidden.contains(symbol),
        }
    }

    /// Bytes for the keys of the code kept: none for the code of a fixed
    /// address, the code of every build before this one.
    pub fn key(&self) -> Vec<u8> {
        if *self == Position::default() {
            return vec![];
        }
        let mut out = self.model.name().as_bytes().to_vec();
        for h in &self.hidden {
            out.push(0);
            out.extend_from_slice(h.as_bytes());
        }
        out
    }
}

/// For the functions of a module: whether the code reads the address of a
/// symbol from the GOT, in the model of the code compiled on this thread
/// ([`Position::through_got`], the module telling what it defines and what
/// is local to it).
pub fn through_got_of(module: &ryvex_ir::Module) -> impl Fn(&str) -> bool + '_ {
    use ryvex_ir::Linkage;
    let position = current();
    let functions = module.functions.iter().map(|f| (f.name.as_str(), f.linkage));
    let all: Vec<(&str, Linkage)> = functions.chain(module.data.iter().map(|d| (d.name.as_str(), d.linkage))).collect();
    let defined: std::collections::HashSet<&str> = all.iter().map(|&(name, _)| name).collect();
    let local: std::collections::HashSet<&str> =
        all.iter().filter(|&&(_, linkage)| linkage == Linkage::Local).map(|&(name, _)| name).collect();
    move |symbol: &str| position.through_got(symbol, defined.contains(symbol), local.contains(symbol))
}

thread_local! {
    static CURRENT: RefCell<Rc<Position>> = RefCell::new(Rc::new(Position::default()));
}

/// What the code compiled on this thread is: [`Model::Static`], nothing
/// hidden, unless [`with`] says otherwise.
pub fn current() -> Rc<Position> {
    CURRENT.with(|c| c.borrow().clone())
}

/// Sets what the code compiled on this thread is, from now on.
pub fn set(position: Position) {
    CURRENT.with(|c| *c.borrow_mut() = Rc::new(position));
}

/// Runs `body` with `position` for the code compiled on this thread.
pub fn with<R>(position: Position, body: impl FnOnce() -> R) -> R {
    let before = CURRENT.with(|c| c.replace(Rc::new(position)));
    struct Restore(Option<Rc<Position>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(p) = self.0.take() {
                CURRENT.with(|c| *c.borrow_mut() = p);
            }
        }
    }
    let _restore = Restore(Some(before));
    body()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_goes_through_the_got() {
        let p = Position::new(Model::Pic, ["h".to_string()]);
        assert!(p.through_got("f", true, false) && p.through_got("ext", false, false));
        assert!(!p.through_got("s", true, true) && !p.through_got("h", true, false));
        let e = Position::new(Model::Pie, []);
        assert!(!e.through_got("f", true, false) && e.through_got("ext", false, false));
        assert!(!Position::default().through_got("ext", false, false));
        assert!(Position::default().key().is_empty() && !p.key().is_empty());
    }

    #[test]
    fn per_thread() {
        assert_eq!(current().model, Model::Static);
        let inner = with(Position::new(Model::Pie, []), || current().model);
        assert_eq!(inner, Model::Pie);
        assert_eq!(current().model, Model::Static);
    }
}
