//! Another language for the JVM: programs in Kotlin, compiled by `kotlinc`
//! and run with its standard library on the class path, against `java`:
//! in the interpreter, and as executables of this machine and of the
//! big-endian targets, under qemu where it is installed.
//!
//! The compiler is the one in the directory `KOTLIN_HOME` names, or else
//! the `kotlinc` of the `PATH`; the JDK is the one of the other tests.
//! Without either, every test says that it is skipped; but in CI (where
//! `CI` is set), a JDK whose classes cannot be used, or a `KOTLIN_HOME`
//! whose compiler does not run, fails each test instead.

mod common;

use common::{BIG_ENDIAN, TempDir, cannot_run, every_way, java_on, jdk as tool, parse, usable_jdk};
use ryvex_jvm::{Class, Options, import_with};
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

/// The directory `KOTLIN_HOME` names, if it is set.
fn kotlin_home_set() -> Option<PathBuf> {
    std::env::var_os("KOTLIN_HOME").filter(|d| !d.is_empty()).map(PathBuf::from)
}

/// The directory of the Kotlin compiler: the one with `bin/kotlinc` and
/// `lib/kotlin-stdlib.jar`, or why there is none. In CI, a `KOTLIN_HOME`
/// that is not one is not made up for by the `kotlinc` of the `PATH`.
fn kotlin_home() -> Result<PathBuf, String> {
    let is_home = |d: &Path| d.join("bin/kotlinc").is_file() && d.join("lib/kotlin-stdlib.jar").is_file();
    let named = kotlin_home_set();
    if let Some(home) = named.as_ref().filter(|d| is_home(d)) {
        return Ok(home.clone());
    }
    let not_a_home =
        |d: &Path| format!("KOTLIN_HOME is {}, which has no bin/kotlinc and lib/kotlin-stdlib.jar", d.display());
    if let Some(named) = named.as_ref().filter(|_| common::in_ci()) {
        return Err(not_a_home(named));
    }
    let of_path = std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path).find_map(|dir| {
            let kotlinc = std::fs::canonicalize(dir.join("kotlinc")).ok()?;
            let home = kotlinc.parent()?.parent()?;
            is_home(home).then(|| home.to_path_buf())
        })
    });
    match (of_path, named) {
        (Some(home), _) => Ok(home),
        (None, Some(named)) => Err(format!("{}, and no kotlinc is in the PATH", not_a_home(&named))),
        (None, None) => Err("a kotlinc is needed (in the PATH, or in KOTLIN_HOME)".to_string()),
    }
}

/// The programs compiled, or why they cannot be.
fn compiled() -> Result<&'static Compiled, &'static str> {
    static COMPILED: OnceLock<Result<Compiled, String>> = OnceLock::new();
    COMPILED
        .get_or_init(|| {
            let home = kotlin_home()?;
            remove_stale();
            let dir = TempDir::new("kotlin");
            let kotlinc = home.join("bin/kotlinc");
            let kotlinc = kotlinc.to_str().ok_or_else(|| format!("{} is not UTF-8", kotlinc.display()))?;
            // A compiler older than the JDK may not run with it.
            match tool(kotlinc).arg("-version").output() {
                Ok(o) if o.status.success() => {}
                Ok(o) => {
                    let stderr = String::from_utf8_lossy(&o.stderr);
                    let last = stderr.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim();
                    return Err(format!("{kotlinc} -version fails: {last}"));
                }
                Err(e) => return Err(format!("{kotlinc} does not start: {e}")),
            }
            let mut kotlinc = tool(kotlinc);
            for name in PROGRAMS {
                kotlinc.arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/kotlin").join(format!("{name}.kt")));
            }
            let out = kotlinc.arg("-nowarn").arg("-d").arg(dir.path("classes")).output().map_err(|e| e.to_string())?;
            assert!(out.status.success(), "kotlinc: {}", String::from_utf8_lossy(&out.stderr));
            let mut files = vec![];
            class_files(&dir.path("classes"), &mut files);
            let library = home.join("lib/kotlin-stdlib.jar");
            files.extend(ryvex_jvm::read_jar(&std::fs::read(&library).unwrap()).unwrap().classes);
            Ok(Compiled { dir, classes: parse(&files), library })
        })
        .as_ref()
        .map_err(String::as_str)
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
    let Some(jdk) = usable_jdk(name) else { return };
    let compiled = match compiled() {
        Ok(compiled) => compiled,
        // KOTLIN_HOME says a compiler is meant to be there.
        Err(why) if kotlin_home_set().is_some() => return cannot_run(name, why),
        Err(why) => return eprintln!("{name}: skipped, {why}"),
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
