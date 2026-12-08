//! Records what a plugin must share with the program that loads it (see
//! `src/plugin/abi.rs`): the version of rustc that builds the SDK, the target,
//! and a fingerprint of the sources of the IR and of the plugin boundary.
//!
//! A plugin built with another compiler, or against an IR that changed, would
//! read `ryvex_ir::Function` with another layout; the loader compares these
//! values and refuses such a plugin.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

/// FNV-1a, 64 bits.
fn hash(state: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *state ^= b as u64;
        *state = state.wrapping_mul(0x0100_0000_01b3);
    }
}

/// The `.rs` files under `path` (or `path` itself), sorted.
fn sources(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        let Ok(entries) = fs::read_dir(path) else { return };
        for e in entries.flatten() {
            sources(&e.path(), out);
        }
    } else if path.extension().is_some_and(|e| e == "rs") {
        out.push(path.to_path_buf());
    }
}

fn main() {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let target = env::var("TARGET").unwrap_or_default();

    // "rustc 1.100.1 (20ddd0171 2026-11-25)", with the full commit hash when known.
    let verbose = Command::new(&rustc)
        .arg("-vV")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let mut rustc_version = verbose.lines().next().unwrap_or("rustc (unknown version)").trim().to_string();
    if let Some(commit) = verbose.lines().find_map(|l| l.strip_prefix("commit-hash: ")) {
        rustc_version = format!("{rustc_version} [{}]", commit.trim());
    }

    let roots = [manifest.join("../ryvex-ir/src"), manifest.join("src/plugin/abi.rs")];
    let mut files = vec![];
    for root in &roots {
        println!("cargo:rerun-if-changed={}", root.display());
        sources(root, &mut files);
    }
    if !roots[0].is_dir() {
        println!(
            "cargo:warning=the sources of ryvex-ir are not next to ryvex-sdk; plugins are checked by version only"
        );
    }
    files.sort();
    let mut fingerprint = 0xcbf2_9ce4_8422_2325u64;
    for f in &files {
        let name = f.strip_prefix(&manifest).unwrap_or(f);
        hash(&mut fingerprint, name.to_string_lossy().as_bytes());
        hash(&mut fingerprint, &fs::read(f).unwrap_or_default());
    }

    let info = format!(
        "/// The rustc that built the SDK.\n\
         pub const RUSTC_VERSION: &str = {rustc_version:?};\n\
         /// The target the SDK was built for.\n\
         pub const TARGET: &str = {target:?};\n\
         /// A hash of the sources of the IR and of the plugin boundary.\n\
         pub const SOURCE_HASH: u64 = {fingerprint:#018x};\n"
    );
    fs::write(out_dir.join("build_info.rs"), info).expect("cannot write build_info.rs");
}
