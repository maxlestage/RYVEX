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
//! Calls are relative in every model (but on MIPS64, see below): the linker
//! sends those to a symbol of another module through its PLT entry. On x86-64 the address read from
//! the GOT is a `mov reg, [rip + sym@GOTPCREL]` (`R_X86_64_REX_GOTPCRELX`,
//! which the linker turns into a `lea` when the symbol is in the same
//! module); on AArch64 an `adrp` to the page of the entry and an `ldr` of it
//! (`R_AARCH64_ADR_GOT_PAGE`, `R_AARCH64_LD64_GOT_LO12_NC`); on RISC-V 64 an
//! `auipc` to the entry and an `ld` (`R_RISCV_GOT_HI20`,
//! `R_RISCV_PCREL_LO12_I`); on LoongArch64 a `pcalau12i` and an `ld.d`
//! (`R_LARCH_GOT_PC_HI20`, `R_LARCH_GOT_PC_LO12`); on s390x an `lgrl`
//! (`R_390_GOTENT`); on PowerPC64 with ELFv2 (both byte orders), whose code
//! keeps no TOC pointer, the TOC pointer of the module computed into `r2`
//! from the address of the instruction, then an `addis` and an `ld`
//! (`R_PPC64_GOT16_HA`, `R_PPC64_GOT16_LO_DS`), which ELFv1 reads from the
//! `r2` its descriptors give (its calls are then `R_PPC64_REL24`, after
//! which the linker gets `r2` back); on RISC-V 32 an `auipc` and an `lw`.
//!
//! Some conventions keep the address of the table, or a pointer near it,
//! in a register the prologue sets: i686 in ebx, from a `call` to the next
//! instruction (`R_386_GOTPC`), then `mov reg, [ebx + sym@GOT]`
//! (`R_386_GOT32X`) or, for a symbol of the module, `lea reg,
//! [ebx + sym@GOTOFF]`, and the PLT entries of a module of position read it
//! there too (`R_386_PLT32`); MIPS64 (n64) in `$gp`, from the address of
//! the function its caller leaves in `$t9` (`R_MIPS_GPREL16`, `R_MIPS_SUB`
//! and `R_MIPS_HI16` or `R_MIPS_LO16` in one record), then `ld` from it
//! (`R_MIPS_GOT_DISP`, or `R_MIPS_GOT_PAGE` and `R_MIPS_GOT_OFST` for a
//! symbol of the module), every call being a `jalr $t9` of an address read
//! there (`R_MIPS_CALL16`); SPARC64 in `%l7`, from a `call` to the
//! instruction after its delay slot (`R_SPARC_PC22`, `R_SPARC_PC10`), then
//! `sethi`, `or` and `ldx` (`R_SPARC_GOT22`, `R_SPARC_GOT10`), calls going
//! through the PLT (`R_SPARC_WPLT30`). ARMv7 keeps nothing: a word in the
//! code holds the address of the entry relative to the place
//! (`R_ARM_GOT_PREL`, as in clang's literal pools), and the address of a
//! symbol of the module is relative to the instruction
//! (`R_ARM_MOVW_PREL_NC`, `R_ARM_MOVT_PREL`). Only the backends of
//! WebAssembly, and those for macOS and Windows, have no such code.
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
//! `-fvisibility=hidden`). One of [`Position::protected`] has the
//! visibility `STV_PROTECTED`: other modules see it, and the library that
//! defines it reads its own, whichever the other modules define. The code
//! still reads its address from the GOT, whose entry the linker fills.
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
    /// The symbols of visibility `STV_PROTECTED` the module defines.
    pub protected: BTreeSet<String>,
    /// On RISC-V, whether the code of a shared library reaches its
    /// thread-local variables through `__tls_get_addr`, as clang writes it
    /// for Linux and FreeBSD, and not through descriptors (TLSDESC), as it
    /// does for Android: the dynamic linker of glibc 2.39, say,
    /// refuses the relocation of a descriptor there.
    pub tls_get_addr: bool,
    /// The model of the thread-local variables the command asks for
    /// (`-ftls-model=`): each has that one, or the better one that
    /// [`crate::tls::model`] would choose for it.
    pub tls: Option<crate::tls::Model>,
    /// Whether the program of a fixed address is linked with no shared
    /// library (`-mcmodel=kernel`): every symbol is where the linker puts it.
    pub whole: bool,
}

impl Position {
    pub fn new(model: Model, hidden: impl IntoIterator<Item = String>) -> Position {
        Position { model, hidden: hidden.into_iter().collect(), ..Position::default() }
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

    /// Whether the code reaches what is at `symbol` by its name, defined by
    /// the module or not, as the loads and the stores of a program of a
    /// fixed address do.
    pub fn by_name(&self, symbol: &str) -> bool {
        self.model == Model::Static || self.hidden.contains(symbol)
    }

    /// [`Position::key`] for code that names no other symbol than `names`,
    /// sorted, or their thread-local variables: what the others are changes
    /// nothing of it.
    pub fn key_of(&self, names: &[&str]) -> Vec<u8> {
        let named = |all: &BTreeSet<String>| {
            let own = names.iter().map(|&n| crate::tls::variable_of(n).unwrap_or(n));
            own.filter(|n| all.contains(*n)).map(|n| n.to_string()).collect()
        };
        let (hidden, protected) = (named(&self.hidden), named(&self.protected));
        Position { hidden, protected, ..self.clone() }.key()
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
        for p in &self.protected {
            out.push(1);
            out.extend_from_slice(p.as_bytes());
        }
        if self.tls_get_addr {
            out.push(2);
        }
        if let Some(tls) = self.tls {
            out.extend([3, tls as u8]);
        }
        if self.whole {
            out.push(4);
        }
        out
    }
}

/// For the functions of a module: whether the code reads the address of a
/// symbol from the GOT, in the model of the code compiled on this thread
/// ([`Position::through_got`], the module telling what it defines and what
/// is local to it, a definition that another module may replace not being one
/// of its own, [`crate::weak::defined`]; the atomic operations the backend adds are local too,
/// [`crate::threads::atomics`], as are the functions of [`crate::tls`]).
pub fn through_got_of(module: &ryvex_ir::Module) -> impl Fn(&str) -> bool + '_ {
    let position = current();
    let (defined, local) = (crate::weak::defined(module), crate::weak::local(module));
    move |symbol: &str| {
        let added = crate::threads::is_atomic(symbol) || crate::tls::variable_of(symbol).is_some();
        (defined.contains(symbol) || !added)
            && position.through_got(symbol, defined.contains(symbol), local.contains(symbol))
    }
}

/// [`through_got_of`] on LoongArch, where code for a fixed address too reads
/// from the GOT the address of a symbol the module does not define, unless it
/// is hidden: a variable of a shared library may be behind it, and for
/// `pcalau12i` and `addi.d` ld.lld copies it into the program but gives the
/// code the place of a stub of the PLT, whose instructions the program
/// reads. It is what clang does there.
pub fn through_got_of_loongarch(module: &ryvex_ir::Module) -> impl Fn(&str) -> bool + '_ {
    let position = current();
    let through = through_got_of(module);
    move |symbol: &str| {
        through(symbol)
            || position.model == Model::Static
                && !module.defines(symbol)
                && !position.hidden.contains(symbol)
                && !crate::threads::is_helper(symbol)
    }
}

/// The symbols that `.hidden` names in the text of a statement of assembly,
/// taken out of it: they say what the symbols of the object are
/// ([`Position::hidden`]), and nothing of the code. A text with strings or
/// comments is left as it is.
pub fn hidden_names(text: &mut String) -> Vec<String> {
    let plain = |s: &str| {
        let letter = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$');
        !s.is_empty() && !s.starts_with(|c: char| c.is_ascii_digit()) && s.chars().all(letter)
    };
    let mut names: Vec<String> = vec![];
    if !text.contains(".hidden") || text.contains(['"', '#', '@', '!', '|']) || text.contains("/") {
        return names;
    }
    let mut kept = vec![];
    for statement in text.split(['\n', ';']) {
        let of = statement.trim().strip_prefix(".hidden").filter(|rest| rest.starts_with([' ', '\t']));
        let of: Option<Vec<&str>> = of.map(|rest| rest.split(',').map(str::trim).collect());
        match of {
            Some(of) if of.iter().all(|n| plain(n)) => names.extend(of.iter().map(|n| n.to_string())),
            _ => kept.push(statement),
        }
    }
    if !names.is_empty() {
        *text = kept.join("\n");
    }
    names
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
    fn the_hidden_names_of_assembly() {
        let text = |t: &str| {
            let mut t = t.to_string();
            let names = hidden_names(&mut t);
            (t, names)
        };
        let names = |n: &[&str]| n.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        assert_eq!(text(".hidden a"), (String::new(), names(&["a"])));
        assert_eq!(text("nop\n\t.hidden a, b.c;nop"), ("nop\nnop".into(), names(&["a", "b.c"])));
        // What is not only names is left as it is, for the assembler to say.
        for kept in [".hidden", ".hidden %0", ".hidden a b", ".hiddena", ".ascii \"x;.hidden a\"", "nop # ;.hidden a"] {
            assert_eq!(text(kept), (kept.to_string(), vec![]));
        }
    }

    #[test]
    fn what_goes_through_the_got() {
        let p = Position::new(Model::Pic, ["h".to_string()]);
        assert!(p.through_got("f", true, false) && p.through_got("ext", false, false));
        assert!(!p.through_got("s", true, true) && !p.through_got("h", true, false));
        let e = Position::new(Model::Pie, []);
        assert!(!e.through_got("f", true, false) && e.through_got("ext", false, false));
        assert!(!Position::default().through_got("ext", false, false));
        assert!(Position::default().key().is_empty() && !p.key().is_empty());
        // The key of code that does not name what is hidden.
        let bare = Position::new(Model::Pic, []);
        assert_eq!(p.key_of(&["f"]), bare.key());
        assert_eq!(p.key_of(&["f", "h"]), p.key());
        assert_eq!(p.key_of(&["__ryvex_tls.h"]), p.key());
    }

    #[test]
    fn a_fixed_address_on_loongarch() {
        let m = ryvex_ir::parse::module("fn @f() {\nb0:\n  ret\n}").unwrap();
        let p = Position::new(Model::Static, ["h".to_string()]);
        with(p, || {
            let through = through_got_of_loongarch(&m);
            assert!(through("ext") && !through("f") && !through("h") && !through("__ryvex_thread_self"));
            assert!(!through_got_of(&m)("ext"));
        });
    }

    #[test]
    fn per_thread() {
        assert_eq!(current().model, Model::Static);
        let inner = with(Position::new(Model::Pie, []), || current().model);
        assert_eq!(inner, Model::Pie);
        assert_eq!(current().model, Model::Static);
    }
}
