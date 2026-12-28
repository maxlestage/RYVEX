//! What the importers tell the backend of WebAssembly of a module, besides
//! its IR: the names its host knows it by, and that it is code of a C
//! compiler. Said for the thread that builds, as [`crate::pic`] is.

use ryvex_ir::Type;
use std::cell::RefCell;
use std::collections::BTreeMap;

/// `() -> i32`: the size of the memory, in pages of 64 KiB (`memory.size`).
pub const MEMORY_SIZE: &str = "__ryvex_wasm_memory_size";
/// `(pages: i32) -> i32`: makes the memory larger, and gives the size it had,
/// or -1 where it cannot be (`memory.grow`).
pub const MEMORY_GROW: &str = "__ryvex_wasm_memory_grow";

/// Where a function that the module does not define is in its host: `env`
/// and its own name without them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Import {
    pub module: Option<String>,
    pub field: Option<String>,
}

/// The names of a module for its host.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Interface {
    /// Whether the module follows the C convention of WebAssembly: a pointer
    /// of 4 bytes in memory, a size of 32 bits for the functions of the C
    /// library, and what is on the stack holding anything at first.
    pub c: bool,
    /// By the symbol of the function.
    pub imports: BTreeMap<String, Import>,
    /// The parameters and the results of the functions the module names and
    /// does not define: an object file says them, called or not.
    pub declared: BTreeMap<String, (Vec<Type>, Vec<Type>)>,
    /// The functions exported under a name: their symbol, then the name.
    pub exports: Vec<(String, String)>,
}

thread_local! {
    static CURRENT: RefCell<Interface> = RefCell::default();
}

/// The interface of the module this thread builds.
pub fn current() -> Interface {
    CURRENT.with(|c| c.borrow().clone())
}

/// Puts back the interface there was before.
pub struct Scoped(Interface);

impl Drop for Scoped {
    fn drop(&mut self) {
        CURRENT.with(|c| c.replace(std::mem::take(&mut self.0)));
    }
}

/// Says the interface of the modules this thread builds, until what it
/// returns is dropped.
#[must_use]
pub fn scoped(interface: Interface) -> Scoped {
    Scoped(CURRENT.with(|c| c.replace(interface)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interface_ends_with_its_scope() {
        assert_eq!(current(), Interface::default());
        {
            let _c = scoped(Interface { c: true, ..Interface::default() });
            assert!(current().c);
        }
        assert!(!current().c);
    }
}
