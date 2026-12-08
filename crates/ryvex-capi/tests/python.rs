//! The Python example (examples/python/ryvex_demo.py), which reaches RYVEX
//! through ctypes and libryvex_capi.so.

mod common;

use common::*;
use std::process::Command;

#[test]
fn the_python_example_runs() {
    if !have("python3") {
        eprintln!("python3 is missing: the Python example is not run");
        return;
    }
    let lib = library_dir().join("libryvex_capi.so");
    let script = crate_dir().join("examples/python/ryvex_demo.py");
    let out = run(Command::new("python3").arg("-I").arg(&script).arg(&lib));
    assert!(out.contains("interpret: collatz(27) = 111"), "{out}");
    assert!(out.contains("python: ok"), "{out}");
}
