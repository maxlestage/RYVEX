//! Programs in Swift, turned into LLVM IR by `swiftc -emit-ir -O`, imported,
//! optimized and compiled by RYVEX for x86-64, linked with the Swift runtime
//! by `swiftc`, run, and compared with the same programs compiled by
//! `swiftc -O` alone: the standard output, the standard error and the exit
//! status (or the signal) of every run.
//!
//! The tests are skipped, with a message, when `swiftc` is missing or the
//! host is not x86-64.

use ryvex_codegen::{Arch, Backend};
use ryvex_ir::{Conv, verify};
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

/// The Swift compiler, if this host has one that RYVEX's objects link with.
fn swiftc() -> Option<&'static str> {
    let ok = cfg!(target_arch = "x86_64")
        && Command::new("swiftc").arg("--version").output().is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!("no swiftc for x86-64: skipped");
    }
    ok.then_some("swiftc")
}

/// One run of a program: its arguments and what it reads.
struct Run {
    args: &'static [&'static str],
    stdin: &'static str,
}

const PLAIN: &[Run] = &[Run { args: &[], stdin: "" }];

#[derive(Debug, PartialEq)]
struct Outcome {
    stdout: String,
    stderr: String,
    code: Option<i32>,
    signal: Option<i32>,
}

fn execute(exe: &Path, run: &Run) -> Outcome {
    let mut tries = 0;
    let mut child = loop {
        // No backtrace of the Swift runtime when a program traps: it prints
        // addresses, and takes seconds.
        let spawned = Command::new(exe)
            .args(run.args)
            .env("SWIFT_BACKTRACE", "enable=no")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        match spawned {
            // Another test may fork while this file is still open for writing.
            Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => break r.unwrap_or_else(|e| panic!("{}: {e}", exe.display())),
        }
    };
    child.stdin.take().unwrap().write_all(run.stdin.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    Outcome {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        code: out.status.code(),
        signal: out.status.signal(),
    }
}

fn tool(cmd: &mut Command) {
    let out = cmd.output().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    assert!(out.status.success(), "{cmd:?}:\n{}", String::from_utf8_lossy(&out.stderr));
}

/// The first use of the module cache builds the modules of the standard
/// library: one compiler at a time does it.
static SWIFTC: Mutex<()> = Mutex::new(());

/// Compiles `tests/swift/NAME.swift` with swiftc alone and through RYVEX at
/// each level, and compares every run. Returns the module as imported.
fn check(name: &str, levels: &[ryvex_opt::Level], runs: &[Run]) -> Option<ryvex_ir::Module> {
    let swiftc = swiftc()?;
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/swift").join(format!("{name}.swift"));
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("swift");
    let dir = root.join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cache = root.join("module-cache");
    let (reference, ll) = (dir.join("reference"), dir.join("program.ll"));
    {
        let _one = SWIFTC.lock().unwrap_or_else(|e| e.into_inner());
        // `-lm`: swiftc leaves calls to `sqrt`, `fmod`... in programs that
        // import nothing, and does not link the library of mathematics.
        tool(
            Command::new(swiftc)
                .args(["-O", "-module-cache-path"])
                .arg(&cache)
                .arg(&src)
                .arg("-o")
                .arg(&reference)
                .arg("-lm"),
        );
        tool(
            Command::new(swiftc)
                .args(["-O", "-emit-ir", "-module-cache-path"])
                .arg(&cache)
                .arg(&src)
                .arg("-o")
                .arg(&ll),
        );
    }
    let wanted: Vec<Outcome> = runs.iter().map(|r| execute(&reference, r)).collect();
    let text = std::fs::read_to_string(&ll).unwrap();
    let imported = ryvex_llvm::import(&text, Arch::X86_64).unwrap_or_else(|e| panic!("{name}: {e}"));
    verify::module(&imported).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert!(imported.functions.iter().any(|f| f.uses_swift()), "{name}: nothing of the Swift convention");
    for &level in levels {
        let mut m = imported.clone();
        ryvex_opt::optimize(&mut m, level);
        verify::module(&m).unwrap_or_else(|e| panic!("{name} {level:?}: after the optimizer: {e}"));
        let object = ryvex_x64::X64
            .compile(&m)
            .and_then(|o| ryvex_codegen::elf::write_object(&o))
            .unwrap_or_else(|e| panic!("{name} {level:?}: {e}"));
        let (o, exe) = (dir.join(format!("{level:?}.o")), dir.join(format!("{level:?}")));
        std::fs::write(&o, object).unwrap();
        tool(Command::new(swiftc).arg(&o).arg("-o").arg(&exe).args(["-Xclang-linker", "-no-pie", "-lm"]));
        for (run, want) in runs.iter().zip(&wanted) {
            let got = execute(&exe, run);
            assert_eq!(&got, want, "{name} {level:?} with {:?}", run.args);
        }
    }
    assert!(!wanted.is_empty());
    Some(imported)
}

use ryvex_opt::Level::{O0, O1, O2};

#[test]
fn hello_and_print() {
    check("hello", &[O0, O2], PLAIN);
}

#[test]
fn arithmetic() {
    check("arithmetic", &[O0, O1, O2], PLAIN);
}

#[test]
fn strings() {
    check("strings", &[O2], PLAIN);
}

#[test]
fn arrays_dictionaries_sets() {
    check("collections", &[O2], PLAIN);
}

#[test]
fn structs_and_enums_with_payloads() {
    check("structs_enums", &[O0, O2], PLAIN);
}

/// Vtables, witness tables, existentials, and the dynamic casts that make
/// the Swift runtime look for conformances in the sections of the program.
#[test]
fn classes_and_protocols() {
    let m = check("classes_protocols", &[O0, O2], PLAIN);
    if let Some(m) = m {
        let sections: Vec<&str> = m.data.iter().filter_map(|d| d.section.as_deref()).collect();
        for s in ["swift5_protocol_conformances", "swift5_protocols", "swift5_type_metadata", "swift5_typeref"] {
            assert!(sections.contains(&s), "no object in {s}");
        }
        let relative = m.data.iter().flat_map(|d| &d.relocs).filter(|r| r.form == ryvex_ir::RelocForm::Rel32);
        assert!(relative.count() > 100, "relative pointers");
    }
}

/// Unspecialized generic functions size their values when the program
/// runs: `alloca`s of a size that is not a constant.
#[test]
fn generics() {
    let m = check("generics", &[O0, O2], PLAIN);
    if let Some(m) = m {
        assert!(m.function("__ryvex_alloca").is_some(), "no alloca of a size known when the program runs");
    }
}

#[test]
fn closures() {
    check("closures", &[O2], PLAIN);
}

/// Errors travel in the register the Swift convention keeps for them.
#[test]
fn optionals_and_errors() {
    check("optionals_errors", &[O0, O1, O2], PLAIN);
}

#[test]
fn arguments_stdin_exit_codes_and_traps() {
    let runs = [
        Run { args: &[], stdin: "" },
        Run { args: &["one", "two words", "🌍"], stdin: "1 2 3\nhello there 4\n\nthe longest line of all, 100\n" },
        Run { args: &["fail"], stdin: "5\n" },
        // An index out of range: the program stops on an illegal instruction.
        Run { args: &["trap"], stdin: "" },
    ];
    check("process", &[O0, O2], &runs);
}

#[test]
fn prime_sieve() {
    check("sieve", &[O2], &[Run { args: &["200000", "3"], stdin: "" }, Run { args: &["2"], stdin: "" }]);
}

#[test]
fn nbody_floating_point() {
    check("nbody", &[O2], &[Run { args: &["2000"], stdin: "" }]);
}

/// The importer refuses what it cannot translate, and says what.
#[test]
fn unsupported_conventions_are_refused() {
    let module = |body: &str| format!("target triple = \"x86_64-unknown-linux-gnu\"\n{body}\n");
    let cases = [
        ("define swifttailcc void @f(ptr swiftasync %c) {\n  ret void\n}", "swifttailcc"),
        ("define void @f(ptr swiftself %c) {\n  ret void\n}", "not `swiftcc`"),
        ("define swiftcc void @f(i64 %a, ...) {\n  ret void\n}", "variadic"),
        (
            "define swiftcc { i64, i64, i64, i64, i64 } @f() {\n  ret { i64, i64, i64, i64, i64 } zeroinitializer\n}",
            "result registers",
        ),
    ];
    for (body, why) in cases {
        let e = ryvex_llvm::import(&module(body), Arch::X86_64).unwrap_err().to_string();
        assert!(e.contains(why), "{e:?} should say {why:?}");
    }
    let swift = "define swiftcc i64 @f(i64 %a, ptr swiftself %c) {\n  ret i64 %a\n}";
    let aarch64 = format!("target triple = \"aarch64-unknown-linux-gnu\"\n{swift}\n");
    let e = ryvex_llvm::import(&aarch64, Arch::Aarch64).unwrap_err().to_string();
    assert!(e.contains("x86-64 only"), "{e}");
    // On x86-64: the context and the error are the last two parameters, the
    // error the first result.
    let m = ryvex_llvm::import(&module(swift), Arch::X86_64).unwrap();
    verify::module(&m).unwrap();
    let f = m.function("f").unwrap();
    use ryvex_ir::Type::{I64, Ptr};
    assert_eq!(
        (f.conv, &f.params[..], f.ret, &f.extra_rets[..]),
        (Conv::Swift, &[I64, Ptr, Ptr][..], Some(Ptr), &[I64][..])
    );
}
