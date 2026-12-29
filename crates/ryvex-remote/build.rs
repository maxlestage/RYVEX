//! The digest of the sources that make code, which tells the backend of
//! rustc and a worker, two executables, that they compile the same way.

#[allow(dead_code)]
#[path = "../ryvex-ir/src/sha256.rs"]
mod sha256;

use std::path::{Path, PathBuf};

/// The crates between a module of the IR and its code.
const CRATES: [&str; 17] = [
    "ryvex-ir",
    "ryvex-opt",
    "ryvex-codegen",
    "ryvex-asm",
    "ryvex-remote",
    "ryvex-x64",
    "ryvex-x86",
    "ryvex-a64",
    "ryvex-armv7",
    "ryvex-rv64",
    "ryvex-rv32",
    "ryvex-la64",
    "ryvex-ppc64",
    "ryvex-mips64",
    "ryvex-s390x",
    "ryvex-sparc64",
    "ryvex-wasm",
];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    for path in entries.map(|e| e.expect("an entry of a directory").path()) {
        if path.is_dir() {
            sources(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn main() {
    let mut digest = sha256::Sha256::new();
    for name in CRATES {
        let dir = Path::new("..").join(name).join("src");
        println!("cargo:rerun-if-changed={}", dir.display());
        let mut files = vec![];
        sources(&dir, &mut files);
        files.sort();
        for file in files {
            let bytes = std::fs::read(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
            let path = file.to_string_lossy().replace('\\', "/");
            for part in [path.as_bytes(), &bytes] {
                digest.update(&(part.len() as u64).to_le_bytes());
                digest.update(part);
            }
        }
    }
    println!("cargo:rustc-env=RYVEX_SOURCES={}", sha256::to_hex(&digest.finish()));
}
