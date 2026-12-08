//! The one error type of the SDK.

use std::fmt;
use std::path::PathBuf;

/// What went wrong, with enough context to be shown as is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The IR does not parse or does not verify, or the interpreter stopped on
    /// an error.
    Ir(String),
    /// A backend could not compile the module.
    Codegen(String),
    /// The JIT could not compile or map the module.
    Jit(String),
    /// No pass of this name is registered.
    UnknownPass { name: String, known: Vec<String> },
    /// A pass of this name is already registered.
    DuplicatePass { name: String, origin: String, previous: String },
    /// A plugin library could not be opened or is not a RYVEX plugin.
    PluginLoad { path: PathBuf, reason: String },
    /// A plugin was built with another compiler, SDK, target or IR than the
    /// program that loads it; `what` names the field that differs.
    PluginMismatch { path: PathBuf, plugin: String, what: &'static str, found: String, expected: String },
    /// A pass panicked; the function may be left half changed.
    PassPanicked { pass: String, origin: String, function: String, message: String },
    /// A pass left a function the verifier rejects.
    BrokenIr { pass: String, origin: String, function: String, reason: String },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::Ir(m) | Error::Codegen(m) | Error::Jit(m) => f.write_str(m),
            Error::UnknownPass { name, known } => write!(f, "unknown pass {name} (passes: {})", known.join(", ")),
            Error::DuplicatePass { name, origin, previous } => {
                write!(f, "pass {name} of {origin} is already registered by {previous}")
            }
            Error::PluginLoad { path, reason } => write!(f, "cannot load plugin {}: {reason}", path.display()),
            Error::PluginMismatch { path, plugin, what, found, expected } => write!(
                f,
                "cannot load plugin {plugin} ({}): it was built with {what} {found}, this program with {expected}; \
                 rebuild the plugin with the same rustc and RYVEX SDK as the program that loads it",
                path.display()
            ),
            Error::PassPanicked { pass, origin, function, message } => {
                write!(f, "pass {pass} of {origin} panicked on @{function}: {message}")
            }
            Error::BrokenIr { pass, origin, function, reason } => {
                write!(f, "pass {pass} of {origin} broke @{function}: {reason}")
            }
        }
    }
}

impl std::error::Error for Error {}

impl From<ryvex_ir::Error> for Error {
    fn from(e: ryvex_ir::Error) -> Error {
        Error::Ir(e.message)
    }
}

impl From<ryvex_codegen::Error> for Error {
    fn from(e: ryvex_codegen::Error) -> Error {
        Error::Codegen(e.0)
    }
}

impl From<ryvex_jit::Error> for Error {
    fn from(e: ryvex_jit::Error) -> Error {
        Error::Jit(e.0)
    }
}

/// The result of the SDK.
pub type Result<T> = std::result::Result<T, Error>;
