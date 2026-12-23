//! Thread-local variables of ELF, where the C library gives each thread
//! its own block of them (Android from API level 29 on,
//! [`crate::Target::elf_tls`]).
//!
//! A module defines such a variable as data in the section `.tdata` (or
//! `.tbss`, for one of zeros): [`define`]. The object writer puts it in the
//! sections of the same names, with the flag `SHF_TLS`, its symbol
//! `STT_TLS` ([`crate::elf::write_object`]). The module reaches the copy of
//! the running thread, whether it defines the variable or not, by calling
//! the function [`address_function`] names (`__ryvex_tls.NAME`), with no
//! argument, which returns its address. The module does not define that
//! function: the backend (AArch64, x86-64, RISC-V 64, ARMv7, i686) adds it
//! to the object, written in machine code as clang writes the access, in
//! the model clang chooses ([`model`]), with the relocations of that model,
//! which the linker relaxes as it does those of clang. It is the helper
//! `tls_access` of `ryvex_a64`, `ryvex_x64`, `ryvex_rv64`, `ryvex_armv7` and
//! `ryvex_x86`, as `rustc_codegen_ryvex` uses that of local-exec.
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
//! The linker lays out the blocks; on AArch64, bionic wants the segment of
//! the thread-local variables of an executable (`PT_TLS`) aligned to 64
//! bytes at least, past the slots it keeps after the thread pointer: the
//! start files of the NDK (`crtbegin_static.o`, `crtbegin_dynamic.o`) have
//! an empty `.tdata` of that alignment, which the executables of RYVEX get,
//! as those of clang do. The objects keep the alignment of their variables.

use crate::pic::{Model as Code, Position};
use ryvex_ir::{Data, Inst, Module};

/// The prefix of the functions that give the address of a thread-local
/// variable.
pub const PREFIX: &str = "__ryvex_tls.";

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
    /// module may define: through `__tls_get_addr` on x86-64 and ARMv7
    /// (`___tls_get_addr` on i686), a descriptor (TLSDESC) on AArch64, and
    /// on RISC-V 64 either, as [`crate::pic::Position::tls_get_addr`] says.
    GeneralDynamic,
    /// As [`Model::GeneralDynamic`], for a variable of the module: the
    /// block of the module from `__tls_get_addr`, plus the offset of the
    /// variable in it, on x86-64 and i686; the access of general-dynamic
    /// elsewhere, as clang does.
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
    match position.model {
        Code::Pic if (local && defined) || hidden => Model::LocalDynamic,
        Code::Pic => Model::GeneralDynamic,
        _ if defined || hidden => Model::LocalExec,
        _ => Model::InitialExec,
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
