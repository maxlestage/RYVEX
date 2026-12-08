//! The boundary between a program and a plugin library.
//!
//! A plugin is a `cdylib` that exports one C function, [`ENTRY_POINT`]
//! (`ryvex_plugin_v1`), returning a [`PluginDescriptor`]. The Rust ABI is not
//! stable, so the boundary has two parts:
//!
//! - the descriptor itself is `#[repr(C)]` and made of C types only: the
//!   program can read it whatever compiler built the plugin. It starts with
//!   [`ABI_VERSION`], then names the SDK version, the rustc version, the target
//!   and a fingerprint of the IR the plugin was built with;
//! - once these match the program's own, the passes are called with a
//!   `*mut ryvex_ir::Function`: both sides were built by the same compiler from
//!   the same IR, so they agree on its layout.
//!
//! A pass runs inside the plugin behind `catch_unwind`: a panic never crosses
//! the boundary, it comes back as a status and a message.
//!
//! The layout of [`PluginDescriptor`] and [`RawPass`] is fixed for a given
//! [`ABI_VERSION`]; changing it means a new version and a new entry point.

use super::{Pass, Plugin};
use ryvex_ir::Function;
use std::ffi::{CStr, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::OnceLock;

mod build_info {
    include!(concat!(env!("OUT_DIR"), "/build_info.rs"));
}

/// The version of the boundary; the first field of every descriptor.
pub const ABI_VERSION: u32 = 1;

/// The symbol a plugin library exports.
pub const ENTRY_POINT: &CStr = c"ryvex_plugin_v1";

/// The version of the SDK, which plugins must share with the program.
pub const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The rustc that built the SDK, with its commit.
pub const RUSTC_VERSION: &str = build_info::RUSTC_VERSION;

/// The target the SDK was built for.
pub const TARGET: &str = build_info::TARGET;

/// A fingerprint of the IR as compiled here: the hash of the sources of
/// `ryvex-ir` and of this boundary, mixed with the size and alignment of the
/// types that cross it.
pub const IR_FINGERPRINT: u64 = fingerprint();

const fn mix(mut h: u64, x: u64) -> u64 {
    let bytes = x.to_le_bytes();
    let mut i = 0;
    while i < 8 {
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
        i += 1;
    }
    h
}

const fn fingerprint() -> u64 {
    use ryvex_ir::*;
    use std::mem::{align_of, size_of};
    let layouts = [
        size_of::<Function>(),
        align_of::<Function>(),
        size_of::<InstData>(),
        size_of::<Inst>(),
        align_of::<Inst>(),
        size_of::<BlockData>(),
        size_of::<Term>(),
        size_of::<Type>(),
        size_of::<Option<Type>>(),
        size_of::<Value>(),
        size_of::<Block>(),
        size_of::<Linkage>(),
        size_of::<String>(),
        size_of::<Vec<Value>>(),
        size_of::<(Block, Value)>(),
        size_of::<(u64, Block)>(),
    ];
    let mut h = build_info::SOURCE_HASH;
    let mut i = 0;
    while i < layouts.len() {
        h = mix(h, layouts[i] as u64);
        i += 1;
    }
    h
}

/// A string borrowed across the boundary: UTF-8 bytes, not terminated.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RawStr {
    pub ptr: *const u8,
    pub len: usize,
}

impl RawStr {
    pub const fn new(s: &str) -> RawStr {
        RawStr { ptr: s.as_ptr(), len: s.len() }
    }

    /// A copy of the string, invalid UTF-8 replaced.
    ///
    /// # Safety
    /// `ptr` must point to `len` readable bytes (or `len` be 0).
    pub unsafe fn to_string_lossy(self) -> String {
        if self.ptr.is_null() || self.len == 0 {
            return String::new();
        }
        // SAFETY: the caller promises `len` readable bytes at `ptr`.
        let bytes = unsafe { std::slice::from_raw_parts(self.ptr, self.len) };
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// What [`RawPass::run`] returns: nothing changed.
pub const STATUS_UNCHANGED: u32 = 0;
/// What [`RawPass::run`] returns: the function changed.
pub const STATUS_CHANGED: u32 = 1;
/// What [`RawPass::run`] returns: the pass panicked; the message is written.
pub const STATUS_PANICKED: u32 = 2;

/// Runs a pass of the plugin on a function: `state` is [`RawPass::state`];
/// on a panic, the message is stored in `*message`.
pub type RunFn = unsafe extern "C" fn(state: *const c_void, func: *mut Function, message: *mut String) -> u32;

/// A pass of a plugin, as the program sees it. The pointers live as long as
/// the library stays loaded.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RawPass {
    pub name: RawStr,
    pub description: RawStr,
    pub state: *const c_void,
    pub run: RunFn,
}

/// What the entry point of a plugin returns. The fields up to `version` are
/// read before anything else, and only plain C types are read until they
/// have been checked against the program.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PluginDescriptor {
    /// [`ABI_VERSION`] of the SDK the plugin was built with; read first.
    pub abi_version: u32,
    pub sdk_version: RawStr,
    pub rustc_version: RawStr,
    pub target: RawStr,
    pub ir_fingerprint: u64,
    /// The name of the plugin, for messages.
    pub name: RawStr,
    pub version: RawStr,
    /// `pass_count` passes.
    pub passes: *const RawPass,
    pub pass_count: usize,
}

/// The type of the entry point.
pub type EntryFn = unsafe extern "C" fn() -> *const PluginDescriptor;

/// A field of a descriptor that differs from the program's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mismatch {
    pub what: &'static str,
    pub found: String,
    pub expected: String,
}

impl PluginDescriptor {
    /// The plugin's name, for messages.
    ///
    /// # Safety
    /// The descriptor comes from a plugin of [`ABI_VERSION`], still loaded.
    pub unsafe fn plugin_name(&self) -> String {
        // SAFETY: the caller promises a descriptor of this layout.
        unsafe { self.name.to_string_lossy() }
    }

    /// Checks that the plugin was built like the program: same boundary, SDK,
    /// compiler, target and IR. Reads only the C fields of the descriptor.
    ///
    /// # Safety
    /// The descriptor comes from a plugin still loaded, and has at least the
    /// layout of version 1 of the boundary (every plugin made with the SDK has).
    pub unsafe fn check(&self) -> Result<(), Mismatch> {
        if self.abi_version != ABI_VERSION {
            return Err(Mismatch {
                what: "plugin ABI version",
                found: self.abi_version.to_string(),
                expected: ABI_VERSION.to_string(),
            });
        }
        // SAFETY: the version matches, the strings are where version 1 puts them.
        let (sdk, rustc, target) = unsafe {
            (self.sdk_version.to_string_lossy(), self.rustc_version.to_string_lossy(), self.target.to_string_lossy())
        };
        let differs = |what, found: String, expected: &str| {
            (found != expected).then(|| Mismatch { what, found, expected: expected.to_string() })
        };
        let mismatch = differs("RYVEX SDK", sdk, SDK_VERSION)
            .or_else(|| differs("compiler", rustc, RUSTC_VERSION))
            .or_else(|| differs("target", target, TARGET))
            .or_else(|| {
                differs("IR fingerprint", format!("{:016x}", self.ir_fingerprint), &format!("{IR_FINGERPRINT:016x}"))
            });
        mismatch.map_or(Ok(()), Err)
    }

    /// The passes of the plugin.
    ///
    /// # Safety
    /// [`check`](Self::check) succeeded and the library is still loaded.
    pub unsafe fn passes(&self) -> &[RawPass] {
        if self.passes.is_null() || self.pass_count == 0 {
            return &[];
        }
        // SAFETY: the plugin made `pass_count` passes at `passes`, alive while it is loaded.
        unsafe { std::slice::from_raw_parts(self.passes, self.pass_count) }
    }
}

/// What a plugin library keeps for its whole life: the plugin, its passes,
/// and the descriptor pointing into them.
pub struct Exported {
    descriptor: PluginDescriptor,
    _plugin: Box<dyn Plugin>,
    _passes: Box<[Box<dyn Pass>]>,
    _raw: Box<[RawPass]>,
}

// SAFETY: the descriptor points only into the plugin and the passes owned
// next to it, which are `Send + Sync` and never changed after `describe`.
unsafe impl Send for Exported {}
// SAFETY: as above; the descriptor is only read.
unsafe impl Sync for Exported {}

impl Exported {
    /// Describes a plugin: its passes are made once, here.
    pub fn new(plugin: Box<dyn Plugin>) -> Exported {
        let passes: Box<[Box<dyn Pass>]> = plugin.passes().into_boxed_slice();
        let raw: Box<[RawPass]> = passes
            .iter()
            .map(|p| RawPass {
                name: RawStr::new(p.name()),
                description: RawStr::new(p.description()),
                state: p as *const Box<dyn Pass> as *const c_void,
                run: run_pass,
            })
            .collect();
        let descriptor = PluginDescriptor {
            abi_version: ABI_VERSION,
            sdk_version: RawStr::new(SDK_VERSION),
            rustc_version: RawStr::new(RUSTC_VERSION),
            target: RawStr::new(TARGET),
            ir_fingerprint: IR_FINGERPRINT,
            name: RawStr::new(plugin.name()),
            version: RawStr::new(plugin.version()),
            passes: raw.as_ptr(),
            pass_count: raw.len(),
        };
        Exported { descriptor, _plugin: plugin, _passes: passes, _raw: raw }
    }

    pub fn descriptor(&self) -> &PluginDescriptor {
        &self.descriptor
    }
}

/// The [`RunFn`] of every pass made by [`Exported`].
unsafe extern "C" fn run_pass(state: *const c_void, func: *mut Function, message: *mut String) -> u32 {
    // SAFETY: `state` is a `Box<dyn Pass>` owned by an `Exported` that lives
    // as long as the library; `func` and `message` are valid for the call,
    // and of the same layout on both sides (checked at load).
    let (pass, func) = unsafe { (&*(state as *const Box<dyn Pass>), &mut *func) };
    match catch_unwind(AssertUnwindSafe(|| pass.run(func))) {
        Ok(false) => STATUS_UNCHANGED,
        Ok(true) => STATUS_CHANGED,
        Err(payload) => {
            let text = super::panic_message(payload.as_ref());
            // SAFETY: `message` is a `String` of the program, valid for the call.
            unsafe { *message = text };
            STATUS_PANICKED
        }
    }
}

static EXPORTED: OnceLock<Option<Exported>> = OnceLock::new();

/// The body of the entry point of a plugin library: makes the plugin once and
/// returns its descriptor, or null if making it panicked. Called by
/// [`export_plugin!`](crate::export_plugin); one plugin per library.
pub fn export(make: fn() -> Box<dyn Plugin>) -> *const PluginDescriptor {
    let exported = EXPORTED.get_or_init(|| catch_unwind(|| Exported::new(make())).ok());
    match exported {
        Some(e) => e.descriptor(),
        None => std::ptr::null(),
    }
}

/// Makes a library a RYVEX plugin: exports the entry point
/// [`ryvex_plugin_v1`](ENTRY_POINT) for a type that implements
/// [`Plugin`](crate::plugin::Plugin) and [`Default`].
///
/// The crate is built as a `cdylib`, with the same rustc and the same
/// `ryvex-sdk` as the program that loads it:
///
/// ```toml
/// [lib]
/// crate-type = ["cdylib"]
///
/// [dependencies]
/// ryvex-sdk = { path = "../ryvex-sdk" }
/// ```
///
/// ```
/// use ryvex_sdk::ir::Function;
/// use ryvex_sdk::plugin::{Pass, Plugin};
///
/// struct Nothing;
///
/// impl Pass for Nothing {
///     fn name(&self) -> &str {
///         "nothing"
///     }
///     fn run(&self, _: &mut Function) -> bool {
///         false
///     }
/// }
///
/// #[derive(Default)]
/// struct MyPlugin;
///
/// impl Plugin for MyPlugin {
///     fn name(&self) -> &str {
///         "my-plugin"
///     }
///     fn passes(&self) -> Vec<Box<dyn Pass>> {
///         vec![Box::new(Nothing)]
///     }
/// }
///
/// ryvex_sdk::export_plugin!(MyPlugin);
/// # fn main() {
/// #     let d = unsafe { &*ryvex_plugin_v1() };
/// #     assert_eq!(unsafe { d.plugin_name() }, "my-plugin");
/// # }
/// ```
#[macro_export]
macro_rules! export_plugin {
    ($plugin:ty) => {
        /// The entry point RYVEX looks for in a plugin library.
        #[unsafe(no_mangle)]
        pub extern "C" fn ryvex_plugin_v1() -> *const $crate::plugin::PluginDescriptor {
            fn make() -> ::std::boxed::Box<dyn $crate::plugin::Plugin> {
                ::std::boxed::Box::new(<$plugin as ::std::default::Default>::default())
            }
            $crate::plugin::export(make)
        }
    };
}
