//! The C front-end of RYVEX: C17 source to a module of the RYVEX IR, with no
//! other compiler involved.
//!
//! - [`pp`]: the preprocessor, with the headers of the system C library and a
//!   few freestanding headers of its own (`stddef.h`, `stdint.h`,
//!   `stdbool.h`, `stdarg.h`, `limits.h`, `float.h`...);
//! - [`parse`]: the parser, which also checks types and builds a typed tree
//!   ([`ast`]), with the C types of [`types`];
//! - [`codegen`]: the lowering of the tree to the IR, with the calling
//!   conventions of [`abi`]; the module is verified, then optimized by
//!   `ryvex-opt`.
//!
//! Types follow LP64 (x86-64, AArch64 and RISC-V 64 on Linux). `long double`
//! is `double`. Structures are passed and returned by value as the target's
//! C convention says where the IR can express it; see [`abi`].
//!
//! Not supported, with an error: variable length arrays, K&R function
//! definitions, `_Complex`, `__int128`, `_Atomic`, `va_arg` of a structure,
//! inline assembly; calls to functions of other modules whose structure
//! arguments or result the IR cannot pass as C does (see [`abi`]). Type
//! qualifiers are accepted and not checked: writing a `const` object is not
//! diagnosed.

pub mod abi;
pub mod ast;
pub mod codegen;
pub mod consteval;
pub mod diag;
pub mod lex;
pub mod parse;
pub mod pp;
pub mod types;

pub use diag::{Diagnostic, Diagnostics, Severity};
pub use ryvex_codegen::Arch;
pub use ryvex_opt::Level;

use std::path::{Path, PathBuf};
use std::rc::Rc;

/// What a compilation needs besides the source.
#[derive(Clone, Debug)]
pub struct Options {
    /// Directories searched by `#include`, before those of the system (`-I`).
    pub include_dirs: Vec<PathBuf>,
    /// Macros defined before the source (`-D name[=value]`; no value is 1).
    pub defines: Vec<(String, Option<String>)>,
    /// Macros undefined before the source (`-U name`).
    pub undefines: Vec<String>,
    /// The directories of the system's headers; `None` for those of the C
    /// library of the target ([`pp::system_include_dirs`]).
    pub system_include_dirs: Option<Vec<PathBuf>>,
    pub arch: Arch,
    /// How much to optimize the module.
    pub opt: Level,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            include_dirs: vec![],
            defines: vec![],
            undefines: vec![],
            system_include_dirs: None,
            arch: Arch::host().filter(|a| *a != Arch::Wasm32).unwrap_or(Arch::X86_64),
            opt: Level::O0,
        }
    }
}

impl Options {
    pub fn new(arch: Arch, opt: Level) -> Options {
        Options { arch, opt, ..Options::default() }
    }

    /// Adds a `-D` option: `name` or `name=value`.
    pub fn define(&mut self, def: &str) {
        match def.split_once('=') {
            Some((k, v)) => self.defines.push((k.to_string(), Some(v.to_string()))),
            None => self.defines.push((def.to_string(), None)),
        }
    }
}

/// Compiles a C file to a verified and optimized module.
pub fn compile(source_path: &Path, options: &Options) -> Result<ryvex_ir::Module, Diagnostics> {
    let text = match std::fs::read(source_path) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) => {
            return Err(Diagnostics::single(Diagnostic::new(
                Severity::Error,
                format!("cannot read {}: {e}", source_path.display()),
            )));
        }
    };
    compile_source(&source_path.display().to_string(), Some(source_path.to_path_buf()), &text, options)
}

/// Compiles C source given as text; `name` is the file name shown in
/// diagnostics, and `#include "..."` looks in the current directory first.
pub fn compile_str(name: &str, source: &str, options: &Options) -> Result<ryvex_ir::Module, Diagnostics> {
    compile_source(name, None, source, options)
}

fn compile_source(
    name: &str,
    path: Option<PathBuf>,
    source: &str,
    options: &Options,
) -> Result<ryvex_ir::Module, Diagnostics> {
    if options.arch == Arch::Wasm32 {
        return Err(Diagnostics::single(Diagnostic::new(
            Severity::Error,
            "wasm32 is not a target of the C front-end (it needs an ILP32 layout)",
        )));
    }
    if matches!(options.arch, Arch::Loongarch64 | Arch::Ppc64le) {
        return Err(Diagnostics::single(Diagnostic::new(
            Severity::Error,
            format!(
                "{} is not a target of the C front-end yet (its calling convention is not written)",
                options.arch.name()
            ),
        )));
    }
    let mut pp = pp::Preprocessor::new(options);
    let path = path.or_else(|| std::env::current_dir().ok().map(|d| d.join(name)));
    let tokens = match pp.run(name, path, Rc::from(source), options) {
        Ok(t) => t,
        Err(e) => return Err(Diagnostics::single(e.render(&pp.map))),
    };
    let unit = match parse::parse(tokens, options.arch) {
        Ok(u) => u,
        Err(errors) => return Err(Diagnostics(errors.iter().map(|e| e.render(&pp.map)).collect())),
    };
    let mut module = match codegen::generate(&unit, options.arch) {
        Ok(m) => m,
        Err(e) => return Err(Diagnostics::single(e.render(&pp.map))),
    };
    if let Err(e) = ryvex_ir::verify::module(&module) {
        return Err(Diagnostics::single(Diagnostic::new(
            Severity::Error,
            format!("internal error: the generated module does not verify: {e}"),
        )));
    }
    ryvex_opt::optimize(&mut module, options.opt);
    Ok(module)
}

/// Preprocesses C source and gives the text of its tokens, one line of
/// output per line of source where possible (as `cc -E` does, roughly).
pub fn preprocess_str(name: &str, source: &str, options: &Options) -> Result<String, Diagnostics> {
    let mut pp = pp::Preprocessor::new(options);
    let tokens = match pp.run(name, None, Rc::from(source), options) {
        Ok(t) => t,
        Err(e) => return Err(Diagnostics::single(e.render(&pp.map))),
    };
    let mut out = String::new();
    let mut last: Option<diag::Loc> = None;
    for t in &tokens {
        match last {
            Some(l) if l.file == t.loc.file && l.line == t.loc.line => out.push(' '),
            Some(_) => out.push('\n'),
            None => {}
        }
        out.push_str(&t.text);
        last = Some(t.loc);
    }
    out.push('\n');
    Ok(out)
}

/// The symbols a module uses without defining them: what a C library or
/// other objects must give at link time.
pub fn external_symbols(m: &ryvex_ir::Module) -> Vec<String> {
    let mut out = vec![];
    let mut add = |name: &str| {
        if !m.defines(name) && !out.iter().any(|x: &String| x == name) {
            out.push(name.to_string());
        }
    };
    for f in &m.functions {
        for b in &f.blocks {
            for &v in &b.insts {
                if let ryvex_ir::Inst::Call(name, ..) | ryvex_ir::Inst::Addr(name) = f.inst(v) {
                    add(name);
                }
            }
        }
    }
    for d in &m.data {
        for r in &d.relocs {
            add(&r.symbol);
        }
    }
    out.sort();
    out
}

/// Whether a module can be linked by RYVEX alone into a static executable:
/// every symbol it uses is defined in it or by the runtime of RYVEX
/// (`memcpy`, `memmove`, `memset`, `memcmp`).
pub fn is_freestanding(m: &ryvex_ir::Module) -> bool {
    let rt = ryvex_codegen::runtime::module();
    external_symbols(m).iter().all(|s| rt.function(s).is_some())
}
