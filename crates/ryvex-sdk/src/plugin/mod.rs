//! Passes of your own: in the program, or in plugin libraries loaded at run
//! time.
//!
//! A [`Pass`] transforms one function and says whether it changed it. A
//! [`Plugin`] is a named set of passes. The [`Registry`] keeps passes by name,
//! with where they come from ([`Origin`]): the optimizer of RYVEX, the program,
//! or a plugin.
//!
//! Every pass the registry runs is checked: when the function was well formed
//! before the pass, the verifier runs after it, and a pass that leaves it
//! broken is reported by name ([`Error::BrokenIr`]),
//! as is a pass that panics ([`Error::PassPanicked`]).
//!
//! # Plugins
//!
//! A plugin is a `cdylib` crate that depends on `ryvex-sdk`, implements
//! [`Plugin`] and exports it with [`export_plugin!`](crate::export_plugin). The
//! program loads it with [`Registry::load_plugin`]:
//!
//! ```no_run
//! use ryvex_sdk::plugin::Registry;
//!
//! let mut registry = Registry::with_builtins();
//! let info = registry.load_plugin("target/debug/libmy_plugin.so")?;
//! println!("{} {}: {}", info.name, info.version, info.passes.join(", "));
//! let mut m = ryvex_sdk::parse(&std::fs::read_to_string("prog.ry-ir").unwrap())?;
//! registry.run_pipeline(&["mul_to_shl", "dce"], &mut m)?;
//! # Ok::<(), ryvex_sdk::Error>(())
//! ```
//!
//! The Rust ABI is not stable: a plugin is built with the same rustc and the
//! same RYVEX SDK as the program that loads it. The loader checks it (see
//! [`abi`]) and refuses any other plugin with
//! [`Error::PluginMismatch`]. The program and its
//! plugins share the heap: both keep Rust's default global allocator (the
//! system's `malloc`). A loaded library stays loaded until the process ends.

pub mod abi;
mod load;
mod registry;

pub use abi::{ABI_VERSION, ENTRY_POINT, PluginDescriptor, RawPass, RawStr, export};
pub use registry::Registry;

use crate::{Error, Result};
use ryvex_ir::{Function, verify};
use std::any::Any;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

/// A transformation of one function.
///
/// `run` takes `&self`: a pass may run on several threads at once; one that
/// keeps statistics uses atomics or a lock.
pub trait Pass: Send + Sync {
    /// The name the pass is registered and called by.
    fn name(&self) -> &str;

    /// One line on what the pass does.
    fn description(&self) -> &str {
        ""
    }

    /// Transforms the function; whether it changed something. The function is
    /// well formed before, and must be after.
    fn run(&self, func: &mut Function) -> bool;
}

/// A named set of passes.
pub trait Plugin: Send + Sync {
    /// The name of the plugin, for messages.
    fn name(&self) -> &str;

    /// Its version, for messages.
    fn version(&self) -> &str {
        ""
    }

    /// Its passes; called once, when the plugin is registered or loaded.
    fn passes(&self) -> Vec<Box<dyn Pass>>;
}

/// A pass made of a function.
///
/// ```
/// use ryvex_sdk::plugin::{FnPass, Registry};
///
/// let mut registry = Registry::new();
/// registry.register(FnPass::new("nothing", |_| false))?;
/// assert_eq!(registry.names(), ["nothing"]);
/// # Ok::<(), ryvex_sdk::Error>(())
/// ```
#[derive(Clone, Copy)]
pub struct FnPass {
    name: &'static str,
    description: &'static str,
    run: fn(&mut Function) -> bool,
}

impl FnPass {
    pub const fn new(name: &'static str, run: fn(&mut Function) -> bool) -> FnPass {
        FnPass { name, description: "", run }
    }

    pub const fn with_description(mut self, description: &'static str) -> FnPass {
        self.description = description;
        self
    }
}

impl Pass for FnPass {
    fn name(&self) -> &str {
        self.name
    }

    fn description(&self) -> &str {
        self.description
    }

    fn run(&self, func: &mut Function) -> bool {
        (self.run)(func)
    }
}

/// Where a registered pass comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The optimizer of RYVEX ([`ryvex_opt::FUNCTION_PASSES`]).
    Builtin,
    /// The program, with [`Registry::register`] or [`Compiler::pass`](crate::Compiler::pass).
    Program,
    /// A plugin: registered in the program (`path` is `None`) or loaded from
    /// a library.
    Plugin { name: String, version: String, path: Option<PathBuf> },
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Origin::Builtin => f.write_str("the RYVEX optimizer"),
            Origin::Program => f.write_str("the program"),
            Origin::Plugin { name, version, path } => {
                write!(f, "plugin {name}")?;
                if !version.is_empty() {
                    write!(f, " {version}")?;
                }
                if let Some(p) = path {
                    write!(f, " ({})", p.display())?;
                }
                Ok(())
            }
        }
    }
}

/// A plugin known to a registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginInfo {
    pub name: String,
    pub version: String,
    /// The library it was loaded from, if any.
    pub path: Option<PathBuf>,
    /// The names of its passes.
    pub passes: Vec<String>,
}

/// The text of a panic.
pub(crate) fn panic_message(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        s.to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "a panic without message".to_string()
    }
}

/// Runs a pass on a function, checked: a panic becomes
/// [`Error::PassPanicked`], and when the function was well formed before, a
/// function the verifier rejects after becomes [`Error::BrokenIr`]. Functions
/// without blocks (declarations) are left alone.
pub fn run_checked(pass: &dyn Pass, origin: &Origin, func: &mut Function) -> Result<bool> {
    if func.blocks.is_empty() {
        return Ok(false);
    }
    let well_formed = verify::function(func).is_ok();
    let name = func.name.clone();
    let changed = catch_unwind(AssertUnwindSafe(|| pass.run(func))).map_err(|payload| Error::PassPanicked {
        pass: pass.name().to_string(),
        origin: origin.to_string(),
        function: name.clone(),
        message: panic_message(payload.as_ref()),
    })?;
    if well_formed {
        // The verifier indexes what the pass left; a pass may leave values
        // that do not exist, and the verifier would panic on them.
        let checked = catch_unwind(AssertUnwindSafe(|| verify::function(func)))
            .unwrap_or_else(|payload| Err(ryvex_ir::Error::new(panic_message(payload.as_ref()))));
        if let Err(e) = checked {
            return Err(Error::BrokenIr {
                pass: pass.name().to_string(),
                origin: origin.to_string(),
                function: name,
                reason: e.message,
            });
        }
    }
    Ok(changed)
}
