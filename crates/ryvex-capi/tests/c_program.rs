//! The C test program (tests/c/test_ryvex.c), compiled with `cc` against
//! include/ryvex.h and the library, linked statically and dynamically.

mod common;

use common::*;
use std::process::Command;

#[test]
fn the_c_program_runs() {
    if !have("cc") {
        eprintln!("cc is missing: the C test program is not built");
        return;
    }
    let lib = library_dir();
    let work = work_dir("c-program");
    let source = crate_dir().join("tests/c/test_ryvex.c");
    let include = crate_dir().join("include");
    let flags = ["-std=c99", "-Wall", "-Wextra", "-Werror", "-pedantic", "-O1"];

    // Static: libryvex_capi.a and the system libraries of the Rust standard library.
    let exe = work.join("test_ryvex_static");
    run(Command::new("cc")
        .args(flags)
        .arg("-I")
        .arg(&include)
        .arg(&source)
        .arg(lib.join("libryvex_capi.a"))
        .args(NATIVE_LIBS)
        .arg("-o")
        .arg(&exe));
    let out = run(Command::new(&exe).arg(&work));
    assert!(out.contains("all C tests passed"), "{out}");

    // Dynamic: -lryvex_capi, found through the rpath.
    let exe = work.join("test_ryvex_dynamic");
    let rpath = format!("-Wl,-rpath,{}", lib.display());
    run(Command::new("cc")
        .args(flags)
        .arg("-I")
        .arg(&include)
        .arg(&source)
        .arg("-L")
        .arg(&lib)
        .arg("-lryvex_capi")
        .arg(rpath)
        .arg("-o")
        .arg(&exe));
    let out = run(Command::new(&exe).arg(&work));
    assert!(out.contains("all C tests passed"), "{out}");
}

/// The header is valid C++ too, and C++ sees the functions with C linkage.
#[test]
fn the_header_compiles_as_cpp() {
    if !have("c++") {
        eprintln!("c++ is missing: the header is not checked as C++");
        return;
    }
    let work = work_dir("cpp-header");
    let source = work.join("header.cpp");
    std::fs::write(&source, "#include \"ryvex.h\"\nint main() { return ryvex_version() == nullptr; }\n").unwrap();
    let include = crate_dir().join("include");
    run(Command::new("c++")
        .args(["-std=c++11", "-Wall", "-Wextra", "-Werror", "-fsyntax-only", "-I"])
        .arg(&include)
        .arg(&source));
}
