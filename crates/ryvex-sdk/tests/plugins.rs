//! Builds the example plugin (`crates/ryvex-plugin-example`) with Cargo, loads
//! it, and runs its passes: the result of the interpreter must not change,
//! and plugins that break the IR, panic or come from another compiler must be
//! reported by name.

use ryvex_sdk::codegen::Arch;
use ryvex_sdk::plugin::{Origin, Registry};
use ryvex_sdk::prelude::*;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// The example plugin built twice: with its test passes, and claiming another
/// compiler.
struct Built {
    plugin: PathBuf,
    foreign: PathBuf,
}

/// Builds the plugin in a target directory of its own, under the target
/// directory of this test (Cargo locks the one the test runs from).
fn built() -> &'static Built {
    static BUILT: OnceLock<Built> = OnceLock::new();
    BUILT.get_or_init(|| {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest = manifest_dir.parent().expect("crates/").join("ryvex-plugin-example").join("Cargo.toml");
        let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-example");
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let file = format!("{}ryvex_plugin_example{}", std::env::consts::DLL_PREFIX, std::env::consts::DLL_SUFFIX);
        let build = |feature: &str, copy_as: &str| {
            let status = Command::new(&cargo)
                .args(["build", "--quiet", "--manifest-path"])
                .arg(&manifest)
                .arg("--target-dir")
                .arg(&target)
                .args(["--features", feature])
                .status()
                .expect("cannot run cargo");
            assert!(status.success(), "cargo build of the example plugin failed");
            let to = target.join(copy_as);
            std::fs::copy(target.join("debug").join(&file), &to).expect("the plugin library");
            to
        };
        let plugin = build("test-passes", &format!("example{}", std::env::consts::DLL_SUFFIX));
        let foreign = build("foreign-abi", &format!("foreign{}", std::env::consts::DLL_SUFFIX));
        Built { plugin, foreign }
    })
}

/// A registry with the builtins and the example plugin.
fn registry() -> Registry {
    let mut r = Registry::with_builtins();
    r.load_plugin(&built().plugin).unwrap();
    r
}

const PROGRAM: &str = "\
export fn @scale(i64) -> i64 {
b0:
  v0:i64 = param 0
  v1:i64 = iconst 8
  v2:i64 = mul v0, v1
  v3:i64 = iconst 4
  v4:i64 = udiv v2, v3
  v5:i64 = iconst 16
  v6:i64 = urem v4, v5
  v7:i64 = iconst 3
  v8:i64 = mul v7, v6
  v9:i64 = iconst 32
  v10:i64 = mul v9, v8
  v11:i64 = add v10, v4
  ret v11
}

export fn @main() -> i64 {
b0:
  v0:i64 = iconst 1234567
  v1:i64 = call @scale(v0)
  ret v1
}
";

const INPUTS: [u64; 7] = [0, 1, 7, 100, 12345, u64::MAX, 1 << 62];

fn results(m: &Module) -> Vec<i64> {
    INPUTS.iter().map(|&x| ryvex_sdk::interpret(m, "scale", &[x]).unwrap().code).collect()
}

#[test]
fn loads_the_plugin() {
    let r = registry();
    let info = &r.plugins()[0];
    assert_eq!(info.name, "example");
    assert_eq!(info.version, ryvex_sdk::VERSION);
    assert_eq!(info.passes, ["mul_to_shl", "udiv_to_lshr", "break_ir", "panic"]);
    let (pass, origin) = r.get("mul_to_shl").unwrap();
    assert_eq!(pass.description(), "multiplications by a power of two become left shifts");
    assert!(matches!(origin, Origin::Plugin { name, .. } if name == "example"));
    assert!(r.contains("fold") && r.contains("udiv_to_lshr"));
}

#[test]
fn plugin_passes_keep_the_results() {
    let r = registry();
    let mut m = ryvex_sdk::parse(PROGRAM).unwrap();
    let before = results(&m);
    assert!(r.run_pipeline(&["mul_to_shl", "udiv_to_lshr"], &mut m).unwrap());
    ryvex_sdk::verify(&m).unwrap();
    let text = m.to_string();
    // Only the multiplication by 3 is left.
    assert_eq!(text.matches(" mul ").count(), 1, "{text}");
    assert!(!text.contains("udiv") && !text.contains("urem"), "{text}");
    assert!(text.contains("shl") && text.contains("lshr") && text.contains("and"), "{text}");
    assert_eq!(results(&m), before);
    // Nothing left to do; the optimizer cleans up after the plugin.
    assert!(!r.run_pipeline(&["mul_to_shl", "udiv_to_lshr"], &mut m).unwrap());
    assert!(r.run_pipeline(&["dce", "compact"], &mut m).unwrap());
    assert_eq!(results(&m), before);
    if Arch::host() == Some(Arch::X86_64) {
        let jit = ryvex_sdk::jit(&m).unwrap();
        // SAFETY: @scale takes an i64 and returns an i64.
        let scale: extern "C" fn(u64) -> i64 = unsafe { jit.get("scale") }.unwrap();
        let jitted: Vec<i64> = INPUTS.iter().map(|&x| scale(x)).collect();
        assert_eq!(jitted, before);
    }
}

#[test]
fn the_compiler_runs_plugin_passes() {
    let r = registry();
    let m = ryvex_sdk::parse(PROGRAM).unwrap();
    let want = ryvex_sdk::interpret(&m, "main", &[]).unwrap().code;
    let compiler = Compiler::new().opt(Level::O1).passes_from(&r, &["mul_to_shl", "udiv_to_lshr", "dce"]).unwrap();
    let mut opt = m.clone();
    compiler.optimize(&mut opt).unwrap();
    assert_eq!(opt.to_string().matches(" mul ").count(), 1, "{opt}");
    assert_eq!(ryvex_sdk::interpret(&opt, "main", &[]).unwrap().code, want);
    for arch in Arch::ALL {
        let bytes = compiler.clone().target(arch).compile(&m).unwrap();
        assert!(!bytes.is_empty());
    }
    if Arch::host() == Some(Arch::X86_64) {
        let jit = compiler.jit(&m).unwrap();
        // SAFETY: @main takes nothing and returns an i64.
        let main: extern "C" fn() -> i64 = unsafe { jit.get("main") }.unwrap();
        assert_eq!(main(), want);
    }
    let err = Compiler::new().passes_from(&r, &["nope"]).unwrap_err();
    assert!(matches!(&err, Error::UnknownPass { name, known } if name == "nope" && known.len() > 10));
}

#[test]
fn a_pass_that_breaks_the_ir_is_named() {
    let r = registry();
    let mut m = ryvex_sdk::parse(PROGRAM).unwrap();
    let err = r.run("break_ir", &mut m).unwrap_err();
    match &err {
        Error::BrokenIr { pass, origin, function, reason } => {
            assert_eq!(pass, "break_ir");
            assert!(origin.starts_with("plugin example "), "{origin}");
            assert_eq!(function, "scale");
            assert!(reason.contains("bad integer constant"), "{reason}");
        }
        e => panic!("unexpected error: {e}"),
    }
    let text = err.to_string();
    assert!(text.starts_with("pass break_ir of plugin example"), "{text}");
}

#[test]
fn a_pass_that_panics_is_named() {
    let r = registry();
    let mut m = ryvex_sdk::parse(PROGRAM).unwrap();
    match r.run("panic", &mut m).unwrap_err() {
        Error::PassPanicked { pass, origin, function, message } => {
            assert_eq!(pass, "panic");
            assert!(origin.contains("example"));
            assert_eq!(function, "scale");
            assert_eq!(message, "the panic pass ran on @scale");
        }
        e => panic!("unexpected error: {e}"),
    }
    // The registry and the plugin still work after the panic.
    let mut m = ryvex_sdk::parse(PROGRAM).unwrap();
    assert!(r.run("mul_to_shl", &mut m).unwrap());
}

#[test]
fn a_plugin_of_another_compiler_is_refused() {
    let mut r = Registry::with_builtins();
    let err = r.load_plugin(&built().foreign).unwrap_err();
    match &err {
        Error::PluginMismatch { plugin, what, found, expected, .. } => {
            assert_eq!(plugin, "example");
            assert_eq!(*what, "compiler");
            assert!(found.starts_with("rustc 0.0.0-foreign"), "{found}");
            assert_eq!(expected, ryvex_sdk::plugin::abi::RUSTC_VERSION);
        }
        e => panic!("unexpected error: {e}"),
    }
    let text = err.to_string();
    assert!(text.contains("rebuild the plugin with the same rustc"), "{text}");
    assert!(r.plugins().is_empty() && !r.contains("mul_to_shl"));
}

#[test]
fn bad_libraries_are_refused() {
    let mut r = registry();
    // Twice the same library.
    let err = r.load_plugin(&built().plugin).unwrap_err();
    assert!(err.to_string().contains("already loaded"), "{err}");
    // Not a library.
    let err = r.load_plugin(env!("CARGO_MANIFEST_PATH")).unwrap_err();
    assert!(matches!(err, Error::PluginLoad { .. }), "{err}");
    // No such file.
    let err = r.load_plugin("/nonexistent/libnothing.so").unwrap_err();
    assert!(matches!(err, Error::PluginLoad { .. }), "{err}");
}
