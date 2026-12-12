//! The registry of passes, by name.

use super::{FnPass, Origin, Pass, Plugin, PluginInfo, run_checked};
use crate::{Error, Result};
use ryvex_ir::{ByteOrder, DataLayout, Function, Module};
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct Entry {
    pass: Arc<dyn Pass>,
    origin: Origin,
}

/// Passes by name, with where they come from, and the plugins they belong to.
///
/// ```
/// use ryvex_sdk::plugin::{FnPass, Registry};
///
/// let mut m = ryvex_sdk::parse("export fn @f() -> i64 {\nb0:\n  v0:i64 = iconst 2\n  v1:i64 = iconst 3\n  v2:i64 = add v0, v1\n  ret v2\n}\n")?;
/// let mut registry = Registry::with_builtins();
/// registry.register(FnPass::new("count", |f| {
///     assert!(f.size() > 0);
///     false
/// }))?;
/// assert!(registry.run_pipeline(&["count", "fold", "dce"], &mut m)?);
/// assert_eq!(ryvex_sdk::interpret(&m, "f", &[])?.code, 5);
/// # Ok::<(), ryvex_sdk::Error>(())
/// ```
#[derive(Default)]
pub struct Registry {
    passes: Vec<Entry>,
    plugins: Vec<PluginInfo>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_struct("Registry").field("passes", &self.names()).field("plugins", &self.plugins).finish()
    }
}

impl Registry {
    /// A registry without any pass.
    pub fn new() -> Registry {
        Registry::default()
    }

    /// A registry with the function passes of the optimizer
    /// ([`ryvex_opt::FUNCTION_PASSES`]: `simplify_cfg`, `fold`, `sccp`...),
    /// as they are for little-endian targets.
    pub fn with_builtins() -> Registry {
        Registry::with_builtins_for(ByteOrder::Little)
    }

    /// [`Registry::with_builtins`], for targets of the byte order given
    /// (`Arch::byte_order`), or of the data layout (`Arch::data_layout`,
    /// the byte order and the width of a pointer): the passes that read
    /// bytes inside values (`gvn`) depend on it.
    pub fn with_builtins_for(layout: impl Into<DataLayout>) -> Registry {
        let mut r = Registry::new();
        for (name, run) in ryvex_opt::function_passes_for(layout) {
            r.passes.push(Entry { pass: Arc::new(FnPass::new(name, run)), origin: Origin::Builtin });
        }
        r
    }

    fn check_free(&self, name: &str, origin: &Origin) -> Result<()> {
        match self.passes.iter().find(|e| e.pass.name() == name) {
            Some(e) => Err(Error::DuplicatePass {
                name: name.to_string(),
                origin: origin.to_string(),
                previous: e.origin.to_string(),
            }),
            None => Ok(()),
        }
    }

    /// Adds a pass of the program.
    pub fn register(&mut self, pass: impl Pass + 'static) -> Result<()> {
        self.check_free(pass.name(), &Origin::Program)?;
        self.passes.push(Entry { pass: Arc::new(pass), origin: Origin::Program });
        Ok(())
    }

    /// Adds the passes of a plugin; none if one of their names is taken.
    pub(crate) fn add_passes(&mut self, passes: Vec<Arc<dyn Pass>>, info: PluginInfo) -> Result<&PluginInfo> {
        let origin = Origin::Plugin { name: info.name.clone(), version: info.version.clone(), path: info.path.clone() };
        for (i, p) in passes.iter().enumerate() {
            self.check_free(p.name(), &origin)?;
            if passes[..i].iter().any(|q| q.name() == p.name()) {
                return Err(Error::DuplicatePass {
                    name: p.name().to_string(),
                    origin: origin.to_string(),
                    previous: origin.to_string(),
                });
            }
        }
        for pass in passes {
            self.passes.push(Entry { pass, origin: origin.clone() });
        }
        self.plugins.push(info);
        Ok(self.plugins.last().expect("just pushed"))
    }

    /// Adds the passes of a plugin of the program itself (not a library).
    pub fn register_plugin(&mut self, plugin: &dyn Plugin) -> Result<&PluginInfo> {
        let passes: Vec<Arc<dyn Pass>> = plugin.passes().into_iter().map(Arc::from).collect();
        let info = PluginInfo {
            name: plugin.name().to_string(),
            version: plugin.version().to_string(),
            path: None,
            passes: passes.iter().map(|p| p.name().to_string()).collect(),
        };
        self.add_passes(passes, info)
    }

    /// Loads a plugin library (a `cdylib` made with
    /// [`export_plugin!`](crate::export_plugin)) and adds its passes.
    ///
    /// The library must have been built with the same rustc, RYVEX SDK and
    /// target as this program: otherwise it is refused with
    /// [`Error::PluginMismatch`], before any of its passes is touched. The
    /// library stays loaded until the process ends. Unix only; elsewhere this
    /// returns [`Error::PluginLoad`].
    pub fn load_plugin(&mut self, path: impl AsRef<Path>) -> Result<&PluginInfo> {
        let path = path.as_ref();
        let full = std::fs::canonicalize(path)
            .map_err(|e| Error::PluginLoad { path: path.to_path_buf(), reason: e.to_string() })?;
        if let Some(p) = self.plugins.iter().find(|p| p.path.as_deref() == Some(full.as_path())) {
            return Err(Error::PluginLoad { path: full, reason: format!("plugin {} is already loaded", p.name) });
        }
        let (passes, info) = super::load::load(&full)?;
        self.add_passes(passes, info)
    }

    /// The plugins registered or loaded, in order.
    pub fn plugins(&self) -> &[PluginInfo] {
        &self.plugins
    }

    /// The names of the passes, in the order they were added.
    pub fn names(&self) -> Vec<&str> {
        self.passes.iter().map(|e| e.pass.name()).collect()
    }

    pub fn contains(&self, name: &str) -> bool {
        self.passes.iter().any(|e| e.pass.name() == name)
    }

    /// A pass and where it comes from.
    pub fn get(&self, name: &str) -> Option<(Arc<dyn Pass>, &Origin)> {
        self.passes.iter().find(|e| e.pass.name() == name).map(|e| (e.pass.clone(), &e.origin))
    }

    /// The passes with their origin and description, in order.
    pub fn iter(&self) -> impl Iterator<Item = (&dyn Pass, &Origin)> {
        self.passes.iter().map(|e| (e.pass.as_ref(), &e.origin))
    }

    pub(crate) fn unknown(&self, name: &str) -> Error {
        Error::UnknownPass { name: name.to_string(), known: self.names().into_iter().map(str::to_string).collect() }
    }

    /// Runs a pass on one function, checked (see [`run_checked`]).
    pub fn run_function(&self, name: &str, func: &mut Function) -> Result<bool> {
        let e = self.passes.iter().find(|e| e.pass.name() == name).ok_or_else(|| self.unknown(name))?;
        run_checked(e.pass.as_ref(), &e.origin, func)
    }

    /// Runs a pass on every function of a module, checked; whether it changed
    /// something.
    pub fn run(&self, name: &str, module: &mut Module) -> Result<bool> {
        self.run_pipeline(&[name], module)
    }

    /// Verifies the module, runs the passes in this order on every function,
    /// each one checked, then verifies the module again (calls between
    /// functions); whether something changed.
    pub fn run_pipeline<S: AsRef<str>>(&self, names: &[S], module: &mut Module) -> Result<bool> {
        let entries = names
            .iter()
            .map(|n| self.passes.iter().find(|e| e.pass.name() == n.as_ref()).ok_or_else(|| self.unknown(n.as_ref())))
            .collect::<Result<Vec<&Entry>>>()?;
        ryvex_ir::verify::module(module)?;
        let mut changed = false;
        for e in entries {
            for f in &mut module.functions {
                changed |= run_checked(e.pass.as_ref(), &e.origin, f)?;
            }
        }
        ryvex_ir::verify::module(module)?;
        Ok(changed)
    }

    /// The paths of the plugin libraries loaded.
    pub fn plugin_paths(&self) -> Vec<PathBuf> {
        self.plugins.iter().filter_map(|p| p.path.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::{Inst, Type};

    const SRC: &str = "export fn @f(i64) -> i64 {\nb0:\n  v0:i64 = param 0\n  v1:i64 = iconst 1\n  v2:i64 = add v0, v1\n  ret v2\n}\n";

    fn module() -> Module {
        ryvex_ir::parse::module(SRC).unwrap()
    }

    struct Pair;

    impl Plugin for Pair {
        fn name(&self) -> &str {
            "pair"
        }

        fn passes(&self) -> Vec<Box<dyn Pass>> {
            vec![Box::new(FnPass::new("first", |_| false)), Box::new(FnPass::new("dce", |_| false))]
        }
    }

    #[test]
    fn names_are_unique() {
        let mut r = Registry::with_builtins();
        assert_eq!(r.names().len(), ryvex_opt::FUNCTION_PASSES.len());
        let err = r.register(FnPass::new("fold", |_| false)).unwrap_err();
        assert_eq!(err.to_string(), "pass fold of the program is already registered by the RYVEX optimizer");
        // A plugin with a taken name adds nothing.
        let err = r.register_plugin(&Pair).unwrap_err();
        assert!(matches!(err, Error::DuplicatePass { ref name, .. } if name == "dce"));
        assert!(!r.contains("first") && r.plugins().is_empty());
        let mut r = Registry::new();
        r.register_plugin(&Pair).unwrap();
        assert_eq!(r.names(), ["first", "dce"]);
        assert_eq!(r.plugins()[0].path, None);
    }

    #[test]
    fn unknown_passes_are_listed() {
        let r = Registry::with_builtins();
        let err = r.run("nope", &mut module()).unwrap_err();
        assert!(err.to_string().starts_with("unknown pass nope (passes: simplify_cfg, fold"), "{err}");
    }

    #[test]
    fn passes_are_checked() {
        let mut r = Registry::with_builtins();
        r.register(FnPass::new("retype", |f| {
            let c = f.add_inst(Inst::Iconst(1), Some(Type::F32));
            f.blocks[0].insts.push(c);
            true
        }))
        .unwrap();
        r.register(FnPass::new("ghost", |f| {
            // A value that does not exist: the verifier must not take the program down.
            f.blocks[0].term = ryvex_ir::Term::Ret(Some(ryvex_ir::Value(999)));
            true
        }))
        .unwrap();
        let err = r.run("retype", &mut module()).unwrap_err();
        assert!(matches!(&err, Error::BrokenIr { pass, origin, function, .. }
            if pass == "retype" && origin == "the program" && function == "f"));
        let err = r.run("ghost", &mut module()).unwrap_err();
        assert!(matches!(&err, Error::BrokenIr { pass, .. } if pass == "ghost"), "{err}");
        // The builtins work.
        let mut m = module();
        assert!(r.run_pipeline(&["fold", "dce", "compact"], &mut m).is_ok());
        assert_eq!(crate::interpret(&m, "f", &[41]).unwrap().code, 42);
    }

    #[test]
    fn an_invalid_module_is_refused_before_any_pass() {
        let mut m = module();
        m.functions[0].blocks[0].term = ryvex_ir::Term::Ret(None);
        let r = Registry::with_builtins();
        assert!(matches!(r.run("dce", &mut m), Err(Error::Ir(_))));
    }
}
