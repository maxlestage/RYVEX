//! Opening plugin libraries: `dlopen` and `dlsym` of the C library, declared
//! here (Unix).

use super::abi::{ENTRY_POINT, EntryFn, PluginDescriptor, RawPass, STATUS_CHANGED, STATUS_UNCHANGED};
use super::{Pass, PluginInfo};
use crate::{Error, Result};
use ryvex_ir::Function;
use std::path::Path;
use std::sync::Arc;

/// A pass of a loaded library, called through its [`RawPass`].
struct LibraryPass {
    name: String,
    description: String,
    raw: RawPass,
}

// SAFETY: the pass behind `raw.state` is `Send + Sync` (the `Pass` trait
// requires it in the plugin), and its library is never unloaded.
unsafe impl Send for LibraryPass {}
// SAFETY: as above.
unsafe impl Sync for LibraryPass {}

impl Pass for LibraryPass {
    fn name(&self) -> &str {
        &self.name
    }

    fn description(&self) -> &str {
        &self.description
    }

    fn run(&self, func: &mut Function) -> bool {
        let mut message = String::new();
        // SAFETY: the descriptor was checked at load: the plugin was built by
        // the same compiler from the same IR, so `Function` and `String` have
        // the same layout on both sides, and both use the system allocator.
        let status = unsafe { (self.raw.run)(self.raw.state, func, &mut message) };
        match status {
            STATUS_UNCHANGED => false,
            STATUS_CHANGED => true,
            // A panic in the plugin, caught there: raised again here, where
            // `run_checked` reports it with the name of the pass.
            _ => std::panic::resume_unwind(Box::new(message)),
        }
    }
}

/// Reads the descriptor a library returned: checks it, then takes its passes.
///
/// # Safety
/// `d` is null or points to a descriptor of a library that stays loaded.
pub(super) unsafe fn from_descriptor(
    d: *const PluginDescriptor,
    path: &Path,
) -> Result<(Vec<Arc<dyn Pass>>, PluginInfo)> {
    let fail = |reason: String| Error::PluginLoad { path: path.to_path_buf(), reason };
    if d.is_null() {
        return Err(fail(format!("{} returned no plugin (it panicked)", ENTRY_POINT.to_string_lossy())));
    }
    // SAFETY: a non-null pointer to a descriptor of a loaded library.
    let d = unsafe { &*d };
    // SAFETY: as above; `check` reads the ABI version before anything else.
    if let Err(m) = unsafe { d.check() } {
        let plugin = if m.what == "plugin ABI version" {
            "?".to_string()
        } else {
            // SAFETY: the ABI version matches: the name is where version 1 puts it.
            unsafe { d.plugin_name() }
        };
        return Err(Error::PluginMismatch {
            path: path.to_path_buf(),
            plugin,
            what: m.what,
            found: m.found,
            expected: m.expected,
        });
    }
    // SAFETY: the descriptor matches this program; its strings and passes live
    // as long as the library.
    let (name, version, raw) = unsafe { (d.plugin_name(), d.version.to_string_lossy(), d.passes()) };
    let mut passes: Vec<Arc<dyn Pass>> = vec![];
    for r in raw {
        // SAFETY: as above.
        let (pass_name, description) = unsafe { (r.name.to_string_lossy(), r.description.to_string_lossy()) };
        passes.push(Arc::new(LibraryPass { name: pass_name, description, raw: *r }));
    }
    let info = PluginInfo {
        name,
        version,
        path: Some(path.to_path_buf()),
        passes: passes.iter().map(|p| p.name().to_string()).collect(),
    };
    Ok((passes, info))
}

#[cfg(unix)]
mod sys {
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlerror() -> *mut c_char;
    }

    const RTLD_NOW: c_int = 2;
    #[cfg(target_os = "macos")]
    const RTLD_LOCAL: c_int = 4;
    #[cfg(not(target_os = "macos"))]
    const RTLD_LOCAL: c_int = 0;

    /// The last error of the dynamic loader.
    fn last_error() -> String {
        // SAFETY: dlerror returns null or a C string valid until the next call.
        let e = unsafe { dlerror() };
        if e.is_null() {
            "unknown error of the dynamic loader".to_string()
        } else {
            // SAFETY: a C string of dlerror.
            unsafe { CStr::from_ptr(e) }.to_string_lossy().into_owned()
        }
    }

    /// Opens a library, never closed: its code may be referenced for the
    /// rest of the process.
    pub fn open(path: &Path) -> Result<*mut c_void, String> {
        let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| "the path holds a NUL byte".to_string())?;
        // SAFETY: a valid C string; dlopen runs the initializers of the library.
        let handle = unsafe { dlopen(c.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
        if handle.is_null() { Err(last_error()) } else { Ok(handle) }
    }

    pub fn symbol(handle: *mut c_void, name: &CStr) -> Option<*mut c_void> {
        // SAFETY: a handle of dlopen and a valid C string.
        let p = unsafe { dlsym(handle, name.as_ptr()) };
        (!p.is_null()).then_some(p)
    }
}

/// Opens the library at `path` (absolute), checks its descriptor and returns
/// its passes.
#[cfg(unix)]
pub(super) fn load(path: &Path) -> Result<(Vec<Arc<dyn Pass>>, PluginInfo)> {
    let fail = |reason: String| Error::PluginLoad { path: path.to_path_buf(), reason };
    let handle = sys::open(path).map_err(fail)?;
    let entry = sys::symbol(handle, ENTRY_POINT).ok_or_else(|| {
        fail(format!(
            "not a RYVEX plugin: it does not export {} (see ryvex_sdk::export_plugin!)",
            ENTRY_POINT.to_string_lossy()
        ))
    })?;
    // SAFETY: the symbol is the entry point of a plugin: a C function without
    // parameters returning a descriptor pointer (its type is part of the name).
    let entry: EntryFn = unsafe { std::mem::transmute::<*mut std::ffi::c_void, EntryFn>(entry) };
    // SAFETY: a C function of the library, which stays loaded.
    let d = unsafe { entry() };
    // SAFETY: the descriptor of a library that is never unloaded.
    unsafe { from_descriptor(d, path) }
}

#[cfg(not(unix))]
pub(super) fn load(path: &Path) -> Result<(Vec<Arc<dyn Pass>>, PluginInfo)> {
    Err(Error::PluginLoad { path: path.to_path_buf(), reason: "plugins are loaded on Unix systems only".to_string() })
}

#[cfg(test)]
mod tests {
    use super::super::abi::{ABI_VERSION, Exported, RawStr};
    use super::super::{FnPass, Pass, Plugin};
    use super::*;

    struct Doubles;

    impl Plugin for Doubles {
        fn name(&self) -> &str {
            "doubles"
        }

        fn version(&self) -> &str {
            "1.2.3"
        }

        fn passes(&self) -> Vec<Box<dyn Pass>> {
            vec![
                Box::new(FnPass::new("nothing", |_| false).with_description("does nothing")),
                Box::new(FnPass::new("boom", |_| panic!("boom"))),
            ]
        }
    }

    fn load_with(edit: impl FnOnce(&mut PluginDescriptor)) -> Result<(Vec<Arc<dyn Pass>>, PluginInfo)> {
        // The descriptor of a plugin, made in this process as a library would.
        let exported = Box::leak(Box::new(Exported::new(Box::new(Doubles))));
        let mut d = *exported.descriptor();
        edit(&mut d);
        let d = Box::leak(Box::new(d));
        // SAFETY: the descriptor and what it points to are leaked: they live forever.
        unsafe { from_descriptor(d, Path::new("/plugins/libdoubles.so")) }
    }

    #[test]
    fn a_matching_descriptor_gives_its_passes() {
        let (passes, info) = load_with(|_| {}).unwrap();
        assert_eq!(info.name, "doubles");
        assert_eq!(info.version, "1.2.3");
        assert_eq!(info.passes, ["nothing", "boom"]);
        assert_eq!(passes[0].description(), "does nothing");
        let mut f = ryvex_ir::parse::function("fn @f() {\nb0:\n  ret\n}\n").unwrap();
        assert!(!passes[0].run(&mut f));
        // A panic in the plugin comes back as a panic of this side, with its message.
        let p = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| passes[1].run(&mut f))).unwrap_err();
        assert_eq!(p.downcast_ref::<String>().map(String::as_str), Some("boom"));
    }

    fn mismatch(edit: impl FnOnce(&mut PluginDescriptor)) -> (String, &'static str, String, String) {
        match load_with(edit).map(|_| ()).unwrap_err() {
            Error::PluginMismatch { plugin, what, found, expected, .. } => (plugin, what, found, expected),
            e => panic!("unexpected error: {e}"),
        }
    }

    #[test]
    fn mismatches_are_refused() {
        let (plugin, what, found, expected) = mismatch(|d| d.abi_version = 7);
        assert_eq!((plugin.as_str(), what), ("?", "plugin ABI version"));
        assert_eq!((found.as_str(), expected), ("7", ABI_VERSION.to_string()));

        let (plugin, what, found, _) = mismatch(|d| d.sdk_version = RawStr::new("0.0.1"));
        assert_eq!((plugin.as_str(), what, found.as_str()), ("doubles", "RYVEX SDK", "0.0.1"));

        let (_, what, _, expected) = mismatch(|d| d.rustc_version = RawStr::new("rustc 1.0.0"));
        assert_eq!((what, expected.as_str()), ("compiler", crate::plugin::abi::RUSTC_VERSION));

        let (_, what, found, _) = mismatch(|d| d.target = RawStr::new("riscv64gc-unknown-none-elf"));
        assert_eq!((what, found.as_str()), ("target", "riscv64gc-unknown-none-elf"));

        let (_, what, ..) = mismatch(|d| d.ir_fingerprint ^= 1);
        assert_eq!(what, "IR fingerprint");
    }

    #[test]
    fn a_null_descriptor_is_refused() {
        // SAFETY: null is accepted.
        let err = unsafe { from_descriptor(std::ptr::null(), Path::new("/x.so")) }.map(|_| ()).unwrap_err();
        assert!(err.to_string().contains("returned no plugin"), "{err}");
    }

    #[test]
    fn the_entry_point_is_the_one_of_the_macro() {
        assert_eq!(ENTRY_POINT.to_str().unwrap(), "ryvex_plugin_v1");
        let source = include_str!("abi.rs");
        assert!(source.contains("pub extern \"C\" fn ryvex_plugin_v1()"));
    }
}
