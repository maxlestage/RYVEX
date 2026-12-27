//! Thread-local variables of the systems that give each thread its own
//! block of them ([`crate::Target::native_tls`]): those of ELF, where the C
//! library does (Android from API level 29 on,
//! [`crate::Target::elf_tls`]), those of Windows and those of macOS.
//!
//! A module defines such a variable as data in the section `.tdata` (or
//! `.tbss`, for one of zeros): [`define`]. The object writer puts it in the
//! sections of the same names, with the flag `SHF_TLS`, its symbol
//! `STT_TLS` ([`crate::elf::write_object`]). The module reaches the copy of
//! the running thread, whether it defines the variable or not, by calling
//! the function [`address_function`] names (`__ryvex_tls.NAME`), with no
//! argument, which returns its address. The module does not define that
//! function: the backend (AArch64, x86-64, RISC-V, ARMv7, i686) adds it
//! to the object, written in machine code as clang writes the access, in
//! the model clang chooses ([`model`]), with the relocations of that model,
//! which the linker relaxes as it does those of clang. It is the helper
//! `tls_access` of `ryvex_a64`, `ryvex_x64`, `ryvex_rv64`, `ryvex_armv7`,
//! `ryvex_x86`, `ryvex_la64`, `ryvex_ppc64`, `ryvex_s390x`, `ryvex_mips64` and
//! `ryvex_sparc64`, as `rustc_codegen_ryvex` uses that of local-exec;
//! `ryvex_rv32` has that of `ryvex_rv64` with loads of 4 bytes.
//!
//! On ARMv7 the offsets are words of the code that the instructions read
//! (`R_ARM_TLS_LE32`, `R_ARM_TLS_IE32`, `R_ARM_TLS_GD32`), and both
//! dynamic models are general-dynamic through `__tls_get_addr`, as clang
//! has them there (it writes no local-dynamic access, nor descriptors
//! unless asked). On i686, initial-exec and the dynamic models reach the
//! global offset table from its address computed in the code
//! (`R_386_TLS_GOTIE`, `R_386_TLS_GD`, `R_386_TLS_LDM`), whose PLT
//! `___tls_get_addr` is called through, with the argument in eax.
//!
//! The relocations of LoongArch64, PowerPC64, s390x, MIPS64 and SPARC64
//! are those of [`Reloc`]. The dynamic models go there through
//! `__tls_get_addr`, as clang writes them, but on s390x, whose function is
//! `__tls_get_offset` and gives the offset from the thread pointer. On s390x
//! the offsets are words of 8 bytes after the code that reads them.
//!
//! On Windows, the variables are in the section `.tls$` of the object
//! ([`crate::coff`]), zeros included; the linker makes one template of those
//! of an image, and the loader gives each thread a copy of it, whose address
//! is in a table of the thread, at the index `_tls_index` of the image. The
//! function reads the table from the block of the thread (`gs:[0x58]`,
//! `[x18, #0x58]`), the copy from the table, and adds the offset of the
//! variable in the template (`IMAGE_REL_AMD64_SECREL`,
//! `IMAGE_REL_ARM64_SECREL_HIGH12A` and `LOW12A`).
//!
//! On macOS, the symbol of a variable names three words of
//! `__DATA,__thread_vars` ([`crate::macho`]): a function of the loader, its
//! key for the variables of the image, and the offset of the variable, which
//! the object gives as the address of its first value (`x$tlv$init`). The
//! function of the module reaches these words as the linker says
//! (`ARM64_RELOC_TLVP_LOAD_PAGE21` and `PAGEOFF12`, `X86_64_RELOC_TLV`) and
//! calls the first, which gives the address and keeps the other registers.
//!
//! The linker lays out the blocks; on AArch64, bionic wants the segment of
//! the thread-local variables of an executable (`PT_TLS`) aligned to 64
//! bytes at least, past the slots it keeps after the thread pointer: the
//! start files of the NDK (`crtbegin_static.o`, `crtbegin_dynamic.o`) have
//! an empty `.tdata` of that alignment, which the executables of RYVEX get,
//! as those of clang do. The objects keep the alignment of their variables.

use crate::Arch;
use crate::pic::{Model as Code, Position};
use ryvex_ir::{Data, Function, Inst, Module, Term, Type};

/// The prefix of the functions that give the address of a thread-local
/// variable.
pub const PREFIX: &str = "__ryvex_tls.";

/// The variable of an image of Windows that has its index among the blocks
/// of each thread: the C library defines it, or the linker of RYVEX.
pub const INDEX: &str = "_tls_index";

/// The function a module calls for the address of the thread-local
/// variable `symbol` in the running thread: `__ryvex_tls.SYMBOL`.
pub fn address_function(symbol: &str) -> String {
    format!("{PREFIX}{symbol}")
}

/// The variable whose address the function `name` gives, if it is one of
/// [`address_function`].
pub fn variable_of(name: &str) -> Option<&str> {
    name.strip_prefix(PREFIX)
}

/// Whether the section `name` holds thread-local variables: `.tdata`,
/// `.tbss` and those whose names begin with them and a dot.
pub fn is_section(name: &str) -> bool {
    [".tdata", ".tbss"]
        .iter()
        .any(|s| name.strip_prefix(s).is_some_and(|rest| rest.is_empty() || rest.starts_with('.')))
}

/// Whether a data object is a thread-local variable: one in a section of
/// [`is_section`].
pub fn is_variable(d: &Data) -> bool {
    d.section.as_deref().is_some_and(is_section)
}

/// A thread-local variable defined by the module: its data, in `.tbss` if
/// it is only zeros, else in `.tdata`; writable, as each thread changes its
/// own copy. A variable placed in another section is refused.
pub fn define(d: Data) -> Result<Data, String> {
    if let Some(section) = d.section.as_deref().filter(|s| !is_section(s)) {
        return Err(format!("the thread-local variable '{}' cannot be placed in the section \"{section}\"", d.name));
    }
    let zeros = d.bytes.iter().all(|&b| b == 0) && d.relocs.is_empty() && d.size() > 0;
    let section = if zeros { ".tbss" } else { ".tdata" };
    let (bytes, size) = if zeros { (vec![], d.size()) } else { (d.bytes, d.zeros) };
    Ok(Data { section: Some(section.into()), writable: true, bytes, zeros: size, ..d })
}

/// Makes a module whose thread-local variables run in the interpreter, which
/// has one thread: the functions of [`address_function`] that it calls give
/// the address of the only copy. A variable that the module does not define
/// is refused, by the name the program gives it.
pub fn in_one_thread(m: &mut Module) -> Result<(), String> {
    let mut called: Vec<String> = vec![];
    for f in &m.functions {
        for &v in f.blocks.iter().flat_map(|b| &b.insts) {
            if let Inst::Call(name, ..) = f.inst(v)
                && variable_of(name).is_some()
                && m.function(name).is_none()
                && !called.contains(name)
            {
                called.push(name.clone());
            }
        }
    }
    for name in called {
        let variable = variable_of(&name).expect("checked").to_string();
        if !m.data.iter().any(|d| d.name == variable) && !m.aliases.iter().any(|a| a.name == variable) {
            return Err(format!("the thread-local variable @{variable} is not defined"));
        }
        let mut f = Function::new(name, vec![], Some(Type::Ptr));
        let b = f.add_block();
        let address = f.add_inst(Inst::Addr(variable), Some(Type::Ptr));
        f.block_mut(b).insts.push(address);
        f.block_mut(b).term = Term::Ret(Some(address));
        m.functions.push(f);
    }
    Ok(())
}

/// Writes [`Reloc`] and what is known of each of its values: its number in
/// object files, its name there and the architectures whose ELF files have
/// it (none for those of Windows and macOS).
macro_rules! relocs {
    ($($(#[$doc:meta])* $kind:ident = $number:literal, $name:literal, [$($arch:ident),*];)*) => {
        /// The relocations of thread-local variables that only an object for a
        /// system linker has, on the architectures where RYVEX links no such
        /// variable itself: LoongArch64, PowerPC64, s390x, MIPS64 and SPARC64;
        /// and those of Windows and macOS.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Reloc {
            $($(#[$doc])* $kind,)*
        }

        impl Reloc {
            /// Every one, in the order of their declarations.
            pub const ALL: &[Reloc] = &[$(Reloc::$kind),*];

            /// Its number in the ELF files of `arch`, which must be one that
            /// has it.
            pub fn elf_number(self, arch: Arch) -> Option<u32> {
                match self {
                    $(Reloc::$kind => [$(Arch::$arch),*].contains(&arch).then_some($number),)*
                }
            }

            /// Its number in the object files that have it.
            pub fn number(self) -> u32 {
                match self {
                    $(Reloc::$kind => $number,)*
                }
            }

            /// Its name in the ABI of its architecture or system.
            pub fn name(self) -> &'static str {
                match self {
                    $(Reloc::$kind => $name,)*
                }
            }
        }
    };
}

relocs! {
    /// LoongArch `pcalau12i` to the page of the entry of the global offset
    /// table that holds the offset from the thread pointer (initial-exec).
    LaIeHi20 = 87, "R_LARCH_TLS_IE_PC_HI20", [Loongarch64];
    /// LoongArch `ld.d` of that entry: its low 12 bits.
    LaIeLo12 = 88, "R_LARCH_TLS_IE_PC_LO12", [Loongarch64];
    /// LoongArch `pcalau12i` to the page of the entries that describe the
    /// variable, or the block of its module, for `__tls_get_addr`
    /// (local-dynamic); [`RelocKind::LaGotLo12`](crate::RelocKind::LaGotLo12)
    /// has the low bits of both dynamic models.
    LaLdHi20 = 95, "R_LARCH_TLS_LD_PC_HI20", [Loongarch64];
    /// The same for general-dynamic.
    LaGdHi20 = 97, "R_LARCH_TLS_GD_PC_HI20", [Loongarch64];
    /// PowerPC64 `add` of the thread pointer to the offset read from the
    /// global offset table: it marks the instruction for the linker.
    PpcTls = 67, "R_PPC64_TLS", [Ppc64le, Ppc64];
    /// PowerPC64: the high part of the offset, from the TOC pointer, of the
    /// entries that describe the variable for `__tls_get_addr`
    /// (general-dynamic).
    PpcGdHa = 82, "R_PPC64_GOT_TLSGD16_HA", [Ppc64le, Ppc64];
    /// PowerPC64: its low part.
    PpcGdLo = 80, "R_PPC64_GOT_TLSGD16_LO", [Ppc64le, Ppc64];
    /// PowerPC64: as [`Reloc::PpcGdHa`], for the block of the module
    /// (local-dynamic).
    PpcLdHa = 86, "R_PPC64_GOT_TLSLD16_HA", [Ppc64le, Ppc64];
    /// PowerPC64: its low part.
    PpcLdLo = 84, "R_PPC64_GOT_TLSLD16_LO", [Ppc64le, Ppc64];
    /// PowerPC64: the high part of the offset of the variable in the block
    /// of its module.
    PpcDtprelHa = 77, "R_PPC64_DTPREL16_HA", [Ppc64le, Ppc64];
    /// PowerPC64: its low part.
    PpcDtprelLo = 75, "R_PPC64_DTPREL16_LO", [Ppc64le, Ppc64];
    /// PowerPC64: the high part of the offset, from the TOC pointer, of the
    /// entry that holds the offset from the thread pointer (initial-exec).
    PpcIeHa = 90, "R_PPC64_GOT_TPREL16_HA", [Ppc64le, Ppc64];
    /// PowerPC64 `ld` of that entry: the low part.
    PpcIeLo = 88, "R_PPC64_GOT_TPREL16_LO_DS", [Ppc64le, Ppc64];
    /// PowerPC64: marks the call of `__tls_get_addr` for the variable
    /// (general-dynamic), before the relocation of the call.
    PpcGdCall = 107, "R_PPC64_TLSGD", [Ppc64le, Ppc64];
    /// PowerPC64: the same for local-dynamic.
    PpcLdCall = 108, "R_PPC64_TLSLD", [Ppc64le, Ppc64];
    /// PowerPC64: the call of `__tls_get_addr` itself, the TOC pointer in r2,
    /// a `nop` after it.
    PpcCall = 10, "R_PPC64_REL24", [Ppc64le, Ppc64];
    /// s390x: marks the call of `__tls_get_offset` for the variable
    /// (general-dynamic).
    S390GdCall = 38, "R_390_TLS_GDCALL", [S390x];
    /// s390x: the same for local-dynamic.
    S390LdCall = 39, "R_390_TLS_LDCALL", [S390x];
    /// s390x: 8 bytes, the offset, from the global offset table, of the
    /// entries that describe the variable (general-dynamic).
    S390Gd = 41, "R_390_TLS_GD64", [S390x];
    /// s390x: 8 bytes, the same for the block of the module
    /// (local-dynamic).
    S390Ldm = 46, "R_390_TLS_LDM64", [S390x];
    /// s390x `larl` of the entry of the global offset table that holds the
    /// offset from the thread pointer (initial-exec).
    S390Ie = 49, "R_390_TLS_IEENT", [S390x];
    /// s390x: 8 bytes, the offset from the thread pointer (local-exec).
    S390Le = 51, "R_390_TLS_LE64", [S390x];
    /// s390x: 8 bytes, the offset of the variable in the block of its
    /// module.
    S390Ldo = 53, "R_390_TLS_LDO64", [S390x];
    /// MIPS: the offset from `$gp` of the entries of the global offset table
    /// that describe the variable (general-dynamic).
    MipsGd = 42, "R_MIPS_TLS_GD", [Mips64el, Mips64];
    /// MIPS: the same for the block of the module (local-dynamic).
    MipsLdm = 43, "R_MIPS_TLS_LDM", [Mips64el, Mips64];
    /// MIPS `lui`: the high part of the offset of the variable in the block
    /// of its module.
    MipsDtprelHi = 44, "R_MIPS_TLS_DTPREL_HI16", [Mips64el, Mips64];
    /// MIPS: its low part.
    MipsDtprelLo = 45, "R_MIPS_TLS_DTPREL_LO16", [Mips64el, Mips64];
    /// MIPS `ld`: the offset from `$gp` of the entry that holds the offset
    /// from the thread pointer (initial-exec).
    MipsIe = 46, "R_MIPS_TLS_GOTTPREL", [Mips64el, Mips64];
    /// MIPS `lui`: the high part of the offset from the thread pointer
    /// (local-exec).
    MipsLeHi = 49, "R_MIPS_TLS_TPREL_HI16", [Mips64el, Mips64];
    /// MIPS: its low part.
    MipsLeLo = 50, "R_MIPS_TLS_TPREL_LO16", [Mips64el, Mips64];
    /// SPARC `sethi`: the high part of the offset, in the global offset
    /// table, of the entries that describe the variable (general-dynamic).
    SparcGdHi22 = 56, "R_SPARC_TLS_GD_HI22", [Sparc64];
    /// SPARC: its low part.
    SparcGdLo10 = 57, "R_SPARC_TLS_GD_LO10", [Sparc64];
    /// SPARC `add` of the address of the table to that offset.
    SparcGdAdd = 58, "R_SPARC_TLS_GD_ADD", [Sparc64];
    /// SPARC `call` of `__tls_get_addr`, which the relocation of the variable
    /// names by itself.
    SparcGdCall = 59, "R_SPARC_TLS_GD_CALL", [Sparc64];
    /// SPARC: as [`Reloc::SparcGdHi22`], for the block of the module
    /// (local-dynamic).
    SparcLdmHi22 = 60, "R_SPARC_TLS_LDM_HI22", [Sparc64];
    /// SPARC: its low part.
    SparcLdmLo10 = 61, "R_SPARC_TLS_LDM_LO10", [Sparc64];
    /// SPARC `add` of the address of the table to that offset.
    SparcLdmAdd = 62, "R_SPARC_TLS_LDM_ADD", [Sparc64];
    /// SPARC `call` of `__tls_get_addr` for the block of the module.
    SparcLdmCall = 63, "R_SPARC_TLS_LDM_CALL", [Sparc64];
    /// SPARC `sethi`: the high part of the offset of the variable in the
    /// block of its module.
    SparcLdoHix22 = 64, "R_SPARC_TLS_LDO_HIX22", [Sparc64];
    /// SPARC `xor`: its low part.
    SparcLdoLox10 = 65, "R_SPARC_TLS_LDO_LOX10", [Sparc64];
    /// SPARC `add` of that offset to the address of the block.
    SparcLdoAdd = 66, "R_SPARC_TLS_LDO_ADD", [Sparc64];
    /// SPARC `sethi`: the high part of the offset, in the global offset
    /// table, of the entry that holds the offset from the thread pointer
    /// (initial-exec).
    SparcIeHi22 = 67, "R_SPARC_TLS_IE_HI22", [Sparc64];
    /// SPARC: its low part.
    SparcIeLo10 = 68, "R_SPARC_TLS_IE_LO10", [Sparc64];
    /// SPARC `ldx` of that entry.
    SparcIeLdx = 70, "R_SPARC_TLS_IE_LDX", [Sparc64];
    /// SPARC `add` of the thread pointer to what it holds.
    SparcIeAdd = 71, "R_SPARC_TLS_IE_ADD", [Sparc64];
    /// SPARC `sethi`: the high part of the offset from the thread pointer,
    /// negative (local-exec).
    SparcLeHix22 = 72, "R_SPARC_TLS_LE_HIX22", [Sparc64];
    /// SPARC `xor`: its low part.
    SparcLeLox10 = 73, "R_SPARC_TLS_LE_LOX10", [Sparc64];
    /// Windows, x86-64: 4 bytes, the offset of the variable in the template
    /// of the image.
    WinSecRel = 11, "IMAGE_REL_AMD64_SECREL", [];
    /// Windows, AArch64 `add`: the bits 12 to 23 of that offset.
    WinSecRelHi12 = 10, "IMAGE_REL_ARM64_SECREL_HIGH12A", [];
    /// Windows, AArch64 `add`: its low 12 bits.
    WinSecRelLo12 = 9, "IMAGE_REL_ARM64_SECREL_LOW12A", [];
    /// macOS, AArch64 `adrp` to the page of what holds the address of the
    /// three words of the variable.
    MacPage21 = 8, "ARM64_RELOC_TLVP_LOAD_PAGE21", [];
    /// macOS, AArch64 `ldr` of that address, which the linker makes an `add`
    /// for a variable of the image.
    MacPageOff12 = 9, "ARM64_RELOC_TLVP_LOAD_PAGEOFF12", [];
    /// macOS, x86-64 `mov` of that address, relative, which the linker makes
    /// a `lea` for a variable of the image.
    MacTlv = 9, "X86_64_RELOC_TLV", [];
}

impl Reloc {
    /// Whether it fills the 16 bits of a PowerPC instruction, which a record
    /// of a big-endian file names by their own address, 2 bytes after that
    /// of the instruction.
    pub fn is_ppc_half(self) -> bool {
        use Reloc::*;
        matches!(self, PpcGdHa | PpcGdLo | PpcLdHa | PpcLdLo | PpcDtprelHa | PpcDtprelLo | PpcIeHa | PpcIeLo)
    }

    /// Whether its symbol is the thread-local variable: not that of the call
    /// of a function.
    pub fn names_variable(self) -> bool {
        self != Reloc::PpcCall
    }
}

/// How the code reaches a thread-local variable, as the ELF ABIs name the
/// models.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Model {
    /// The thread pointer plus an offset the linker knows: a variable of
    /// the executable being linked.
    LocalExec,
    /// The thread pointer plus an offset read from the global offset table:
    /// a variable of the executable or of a library loaded with it.
    InitialExec,
    /// The offset of the variable in the block of its module, which another
    /// module may define: a descriptor (TLSDESC) on AArch64, that or
    /// `__tls_get_addr` on RISC-V, as [`crate::pic::Position::tls_get_addr`]
    /// says, and that function elsewhere (`___tls_get_addr` on i686,
    /// `__tls_get_offset` on s390x).
    GeneralDynamic,
    /// As [`Model::GeneralDynamic`], for a variable of the module: the
    /// block of the module from `__tls_get_addr`, plus the offset of the
    /// variable in it, on x86-64, i686, PowerPC64, s390x, MIPS64 and
    /// SPARC64; the access of general-dynamic elsewhere, as clang does.
    LocalDynamic,
}

/// The model of a variable, as clang chooses it for the code it makes
/// ([`crate::pic`]): in an executable (fixed or of position), local-exec
/// for a variable the module defines or that is hidden, initial-exec for
/// the others; in a shared library, local-dynamic for a variable of the
/// module that no other module sees (`static`, or hidden),
/// general-dynamic for the others. `defined`: the module defines it;
/// `local`: with no linkage outside.
pub fn model(position: &Position, symbol: &str, defined: bool, local: bool) -> Model {
    let hidden = position.hidden.contains(symbol);
    let known = match position.model {
        Code::Pic if (local && defined) || hidden => Model::LocalDynamic,
        Code::Pic => Model::GeneralDynamic,
        _ if defined || hidden => Model::LocalExec,
        _ => Model::InitialExec,
    };
    // What the command asks for, as GCC and clang take it: the best of the
    // two.
    position.tls.map_or(known, |asked| if asked.rank() > known.rank() { asked } else { known })
}

impl Model {
    /// The model of this name, that of `-ftls-model=` and of the attribute
    /// `tls_model`.
    pub fn named(name: &str) -> Option<Model> {
        Some(match name {
            "global-dynamic" => Model::GeneralDynamic,
            "local-dynamic" => Model::LocalDynamic,
            "initial-exec" => Model::InitialExec,
            "local-exec" => Model::LocalExec,
            _ => return None,
        })
    }

    fn rank(self) -> u8 {
        match self {
            Model::GeneralDynamic => 0,
            Model::LocalDynamic => 1,
            Model::InitialExec => 2,
            Model::LocalExec => 3,
        }
    }
}

/// The functions of [`address_function`] a module calls, with their
/// variables and models in the code compiled on this thread
/// ([`crate::pic::current`]), sorted by name.
pub fn needed(module: &Module) -> Vec<(String, String, Model)> {
    let position = crate::pic::current();
    let mut names: Vec<&str> = module
        .functions
        .iter()
        .flat_map(|f| f.insts.iter())
        .filter_map(|i| match &i.inst {
            Inst::Call(name, ..) if variable_of(name).is_some() && !module.defines(name) => Some(name.as_str()),
            _ => None,
        })
        .collect();
    names.sort_unstable();
    names.dedup();
    names
        .into_iter()
        .map(|name| {
            let symbol = variable_of(name).unwrap_or_default();
            // The variable, or another name of one.
            let linkage = module.definitions().find(|&(n, _)| n == symbol).map(|(_, linkage)| linkage);
            let local = linkage.is_some_and(|l| l.is_local());
            (name.to_string(), symbol.to_string(), model(&position, symbol, linkage.is_some(), local))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_models_of_clang() {
        let exe = Position::new(Code::Pie, ["h".to_string()]);
        assert_eq!(model(&exe, "x", true, false), Model::LocalExec);
        assert_eq!(model(&exe, "s", true, true), Model::LocalExec);
        assert_eq!(model(&exe, "ext", false, false), Model::InitialExec);
        assert_eq!(model(&exe, "h", false, false), Model::LocalExec);
        assert_eq!(model(&Position::default(), "ext", false, false), Model::InitialExec);
        let lib = Position::new(Code::Pic, ["h".to_string()]);
        assert_eq!(model(&lib, "x", true, false), Model::GeneralDynamic);
        assert_eq!(model(&lib, "ext", false, false), Model::GeneralDynamic);
        assert_eq!(model(&lib, "s", true, true), Model::LocalDynamic);
        assert_eq!(model(&lib, "h", true, false), Model::LocalDynamic);
        // -ftls-model: never a worse one than the variable has.
        let asked = |p: &Position, name: &str| Position { tls: Model::named(name), ..p.clone() };
        assert_eq!(model(&asked(&lib, "initial-exec"), "x", true, false), Model::InitialExec);
        assert_eq!(model(&asked(&lib, "global-dynamic"), "s", true, true), Model::LocalDynamic);
        assert_eq!(model(&asked(&lib, "local-dynamic"), "ext", false, false), Model::LocalDynamic);
        assert_eq!(model(&asked(&exe, "initial-exec"), "x", true, false), Model::LocalExec);
        assert_eq!(model(&asked(&exe, "local-exec"), "ext", false, false), Model::LocalExec);
        assert!(asked(&lib, "initial-exec").key() != asked(&lib, "local-exec").key());
        assert!(!asked(&Position::default(), "local-exec").key().is_empty());
    }

    #[test]
    fn relocations_of_one_architecture_have_their_own_numbers() {
        for arch in [Arch::Loongarch64, Arch::Ppc64le, Arch::Ppc64, Arch::S390x, Arch::Mips64, Arch::Sparc64] {
            let mut numbers: Vec<u32> = Reloc::ALL.iter().filter_map(|r| r.elf_number(arch)).collect();
            let count = numbers.len();
            numbers.sort_unstable();
            numbers.dedup();
            assert!(count > 3 && numbers.len() == count, "{arch:?}");
        }
        assert!(Reloc::ALL.iter().all(|r| r.elf_number(Arch::X86_64).is_none()));
        assert_eq!(Reloc::WinSecRel.number(), 11);
    }

    #[test]
    fn sections_and_definitions() {
        assert!(is_section(".tdata") && is_section(".tbss.x") && !is_section(".tdatax") && !is_section(".data"));
        let d = |bytes: Vec<u8>, zeros| Data {
            name: "v".into(),
            linkage: ryvex_ir::Linkage::Export,
            writable: false,
            align: 4,
            bytes,
            zeros,
            section: None,
            relocs: vec![],
        };
        let zero = define(d(vec![0; 4], 4)).unwrap();
        assert_eq!((zero.section.as_deref(), zero.bytes.len(), zero.zeros, zero.writable), (Some(".tbss"), 0, 8, true));
        let seven = define(d(vec![7, 0, 0, 0], 4)).unwrap();
        assert_eq!((seven.section.as_deref(), seven.bytes.len(), seven.zeros), (Some(".tdata"), 4, 4));
        assert!(is_variable(&seven) && !is_variable(&d(vec![], 4)));
        let placed = Data { section: Some(".mine".into()), ..d(vec![1], 0) };
        assert!(define(placed).unwrap_err().contains(".mine"));
        assert_eq!(variable_of(&address_function("x")), Some("x"));
    }
}
