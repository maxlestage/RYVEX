//! Another language for the JVM: programs in Kotlin, compiled by `kotlinc`
//! and run with its standard library on the class path, against `java`:
//! in the interpreter, and as executables of this machine and of the
//! big-endian targets, under qemu where it is installed.
//!
//! The compiler is the `kotlinc` of the `PATH`, or the one in the
//! directory `KOTLIN_HOME` names; the JDK is the one of the other tests.
//! Without either, every test says that it is skipped.

mod common;

use common::{BIG_ENDIAN, TempDir, every_way, have_jdk, java_on, jdk as tool, parse};
use ryvex_jvm::{Class, Jdk, Options, import_with};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The programs, compiled once: their classes, those of the standard
/// library, and where both are for `java`.
struct Compiled {
    dir: TempDir,
    classes: Vec<Class>,
    library: PathBuf,
}

const PROGRAMS: [&str; 5] = ["Hello", "Data", "Lambdas", "Collections", "Nulls"];

/// The directory of the Kotlin compiler: the one with `bin/kotlinc` and
/// `lib/kotlin-stdlib.jar`.
fn kotlin_home() -> Option<PathBuf> {
    let is_home = |d: &Path| d.join("bin/kotlinc").is_file() && d.join("lib/kotlin-stdlib.jar").is_file();
    if let Some(home) = std::env::var_os("KOTLIN_HOME").map(PathBuf::from).filter(|d| is_home(d)) {
        return Some(home);
    }
    std::env::split_paths(&std::env::var_os("PATH")?).find_map(|dir| {
        let kotlinc = std::fs::canonicalize(dir.join("kotlinc")).ok()?;
        let home = kotlinc.parent()?.parent()?;
        is_home(home).then(|| home.to_path_buf())
    })
}

fn compiled() -> Option<&'static Compiled> {
    static COMPILED: OnceLock<Option<Compiled>> = OnceLock::new();
    COMPILED
        .get_or_init(|| {
            let home = kotlin_home()?;
            remove_stale();
            let dir = TempDir::new("kotlin");
            // A compiler older than the JDK may not run with it.
            if !tool(home.join("bin/kotlinc").to_str()?).arg("-version").output().is_ok_and(|o| o.status.success()) {
                return None;
            }
            let mut kotlinc = tool(home.join("bin/kotlinc").to_str()?);
            for name in PROGRAMS {
                kotlinc.arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/kotlin").join(format!("{name}.kt")));
            }
            let out = kotlinc.arg("-nowarn").arg("-d").arg(dir.path("classes")).output().ok()?;
            assert!(out.status.success(), "kotlinc: {}", String::from_utf8_lossy(&out.stderr));
            let mut files = vec![];
            class_files(&dir.path("classes"), &mut files);
            let library = home.join("lib/kotlin-stdlib.jar");
            files.extend(ryvex_jvm::read_jar(&std::fs::read(&library).unwrap()).unwrap().classes);
            Some(Compiled { dir, classes: parse(&files), library })
        })
        .as_ref()
}

/// The directory of the compiled programs lives as long as the process:
/// nothing drops a static. Those that earlier runs left are removed here,
/// once the process that made them is gone.
fn remove_stale() {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|n| n.strip_prefix("ryvex-jvm-kotlin-")) else { continue };
        let Some(pid) = rest.split('-').next().filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        else {
            continue;
        };
        if pid != std::process::id().to_string() && !Path::new("/proc").join(pid).exists() {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn class_files(dir: &Path, into: &mut Vec<(String, Vec<u8>)>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            class_files(&path, into);
        } else if path.extension().is_some_and(|e| e == "class") {
            into.push((path.display().to_string(), std::fs::read(&path).unwrap()));
        }
    }
}

/// The differential test of `tests/kotlin/<name>.kt`, whose `main` is in
/// the class `<name>Kt`.
fn program(name: &str) {
    if !have_jdk(name) {
        return;
    }
    let Some(jdk) = Jdk::find().filter(|jdk| jdk.usable().is_ok()) else {
        eprintln!("{name}: skipped, no JDK whose classes can be used is found");
        return;
    };
    let Some(compiled) = compiled() else {
        eprintln!("{name}: skipped, a kotlinc that runs with this JDK is needed (in the PATH, or in KOTLIN_HOME)");
        return;
    };
    let main = format!("{name}Kt");
    let class_path = std::env::join_paths([compiled.dir.path("classes"), compiled.library.clone()]).unwrap();
    let want = java_on(&class_path, &main, &[]);
    let options = Options { heap_bytes: 8 << 20, ..Options::default() };
    let import = |byte_order| {
        let options = Options { byte_order, ..options.clone() };
        import_with(&compiled.classes, &main, &options, Some(&jdk)).unwrap_or_else(|e| panic!("{name}: {e}"))
    };
    every_way(&format!("kotlin-{name}"), &compiled.dir, &import, &want, BIG_ENDIAN);
}

#[test]
fn hello() {
    program("Hello");
}

#[test]
fn data_classes_and_when() {
    program("Data");
}

#[test]
fn lambdas() {
    program("Lambdas");
}

#[test]
fn collections() {
    program("Collections");
}

#[test]
fn nulls_and_exceptions() {
    program("Nulls");
}
